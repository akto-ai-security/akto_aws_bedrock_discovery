const { ListAgentActionGroupsCommand, GetAgentActionGroupCommand } = require('@aws-sdk/client-bedrock-agent');
const { GetResourcePolicyCommand: CorePolicy } = require('@aws-sdk/client-bedrock-agentcore-control');
const { LookupEventsCommand } = require('@aws-sdk/client-cloudtrail');
const { GetPolicyCommand, ListTagsCommand } = require('@aws-sdk/client-lambda');
const { ListPolicyTagsCommand } = require('@aws-sdk/client-iam');
const { GetResourcePolicyCommand, GetSecretValueCommand, DescribeSecretCommand, ListSecretVersionIdsCommand } = require('@aws-sdk/client-secrets-manager');
const { parsePolicyDocument, toArray } = require('./iamPermissions');
const { listAllPages } = require('./traceDiscovery');
const { AWS_ACCOUNT_ID, AWS_REGION, NHI_EXPIRY_SECRET_ARNS, NHI_SECRET_PREFIX, NHI_CREATOR_HISTORY,
    bedrockAgentClient, bedrockAgentCoreControlClient: core, iamClient, lambdaClient,
    secretsClient, trailClient } = require('./config');

const regionAccount = AWS_REGION + ':' + AWS_ACCOUNT_ID + ':';
const secretBase = 'arn:aws:secretsmanager:' + regionAccount + 'secret:';

function tag(tags, ...keys) {
    const entries = Array.isArray(tags) ? tags.map(t => [t.Key ?? t.key, t.Value ?? t.value]) : Object.entries(tags || {});
    for (const key of keys) {
        const entry = entries.find(([k, v]) => k?.toLowerCase() === key.toLowerCase() && typeof v === 'string' && v.trim());
        if (entry) return { key: entry[0], value: entry[1].trim().slice(0, 160) };
    }
    return {};
}

function ownership(tags) {
    const declared = tag(tags, 'Owner', 'OwnerEmail', 'ApplicationOwner', 'Maintainer', 'Team');
    return { owner: declared.value || 'Unknown', ownerTag: declared.key, declaredCreator: tag(tags, 'CreatedBy').value };
}

function policySummary(raw) {
    const doc = parsePolicyDocument(raw);
    if (!doc) return undefined;
    return toArray(doc.Statement).slice(0, 60).map(s => ({
        effect: s.Effect, actions: toArray(s.Action), excludedActions: toArray(s.NotAction),
        principals: toArray(s.Principal).flatMap(p => typeof p === 'string' ? [p] : Object.values(p || {}).flat()),
        excludedPrincipals: Boolean(s.NotPrincipal),
        conditionKeys: Object.values(s.Condition || {}).flatMap(c => Object.keys(c || {}))
    }));
}

let nextLookup = 0;

async function creator(arn, type, optional) {
    if (!NHI_CREATOR_HISTORY) return;
    const eventName = { AGENT: 'CreateAgent', HARNESS: 'CreateHarness', RUNTIME: 'CreateAgentRuntime' }[type];
    const id = arn.split('/').pop();
    for (const value of [arn, id]) {
        const delay = nextLookup - Date.now();
        if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
        nextLookup = Date.now() + 510;
        const result = await optional('Creator history', () => trailClient.send(new LookupEventsCommand({
            LookupAttributes: [{ AttributeKey: 'ResourceName', AttributeValue: value }], MaxResults: 50
        })));
        if (!result.Events) return;
        const event = result.Events.find(e => e.EventName === eventName && e.Resources?.some(r =>
            r.ResourceName === arn || (r.ResourceName === id && e.EventSource === (type === 'AGENT' ? 'bedrock.amazonaws.com' : 'bedrock-agentcore.amazonaws.com'))));
        if (event) {
            let principal = event.Username;
            if (!principal && event.CloudTrailEvent) {
                try { principal = JSON.parse(event.CloudTrailEvent).userIdentity?.arn; } catch {}
            }
            if (principal) return { principal, eventName, time: event.EventTime };
        }
    }
}

async function inspectExpiry(arn, optional) {
    if (!arn) return { expirySource: 'No secret reference' };
    if (!arn.startsWith(secretBase)) return { expirySource: 'External secret' };
    if (!NHI_EXPIRY_SECRET_ARNS.has('ALL') && !NHI_EXPIRY_SECRET_ARNS.has(arn)) return { expirySource: 'Inspection disabled' };
    const result = await optional('Token expiry', async () => {
        let secret;
        try {
            secret = await secretsClient.send(new GetSecretValueCommand({ SecretId: arn, VersionStage: 'AWSCURRENT' }));
        } catch (error) {
            if (['AccessDeniedException', 'AccessDenied'].includes(error.name)) return { expirySource: 'Access denied' };
            if (error.name === 'ResourceNotFoundException') return { expirySource: 'Current secret unavailable' };
            throw error;
        }
        const { SecretString } = secret;
        const unavailable = { expirySource: 'No embedded expiry' };
        if (!SecretString) return { expirySource: 'Unsupported secret format' };
        try {
            const data = SecretString.trimStart().startsWith('{') ? JSON.parse(SecretString) : {};
            const valid = value => Number.isSafeInteger(value) && value > 0 && value <= 253402300799;
            const raw = data.expires_at;
            const epoch = typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}T.*(Z|[+-]\d{2}:\d{2})$/.test(raw)
                ? Math.floor(Date.parse(raw) / 1000) : typeof raw === 'string' && /^\d{1,12}$/.test(raw) ? Number(raw) : raw;
            if (valid(epoch)) return { accessTokenExpiresAt: epoch, expirySource: 'Secret expires_at' };
            const token = data.access_token ?? data.apiKey ?? data.api_key ?? SecretString;
            if (typeof token !== 'string') return unavailable;
            const parts = token.split('.');
            if (parts.length !== 3 || !parts.every(part => /^[A-Za-z0-9_-]+$/.test(part))) return unavailable;
            const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
            if (typeof decode(parts[0])?.alg !== 'string') return unavailable;
            const exp = decode(parts[1])?.exp;
            return valid(exp) ? { accessTokenExpiresAt: exp, expirySource: 'JWT exp (unverified)' } : unavailable;
        } catch {
            return unavailable;
        }
    });
    return result.expirySource ? result : { expirySource: 'Inspection incomplete' };
}

async function secretMetadata(arn, optional) {
    if (!arn) return { storage: 'Unknown' };
    const reference = { storage: 'AWS Secrets Manager', secretArn: arn };
    if (!arn.startsWith(secretBase + 'bedrock-agentcore-identity!default/') &&
        !(NHI_SECRET_PREFIX && arn.startsWith(secretBase + NHI_SECRET_PREFIX))) {
        return { ...reference, inspection: 'Reference only' };
    }
    const input = { SecretId: arn };
    const data = await optional('Secret metadata', () => secretsClient.send(new DescribeSecretCommand(input)));
    const policy = await optional('Secret resource policy', () => secretsClient.send(new GetResourcePolicyCommand(input)));
    const versions = await listAllPages(NextToken => optional('Secret versions', async () => {
        const page = await secretsClient.send(new ListSecretVersionIdsCommand({ ...input, NextToken }));
        return { versions: page.Versions, nextToken: page.NextToken };
    }), page => page.versions);
    const declared = tag(data.Tags, 'CredentialType');
    const expiry = tag(data.Tags, 'ExpiresAt', 'TokenExpiry').value;
    const secretOwner = ownership(data.Tags);
    return {
        ...reference, secretOwner: secretOwner.owner, secretOwnerTag: secretOwner.ownerTag,
        declaredCredentialType: declared.value, credentialTypeTag: declared.key,
        declaredExpiry: expiry && !Number.isNaN(Date.parse(expiry)) ? new Date(expiry).toISOString() : undefined,
        createdAt: data.CreatedDate, rotationEnabled: data.RotationEnabled,
        lastRotated: data.LastRotatedDate, nextRotation: data.NextRotationDate,
        secretLastAccessed: data.LastAccessedDate, secretPolicy: policySummary(policy.ResourcePolicy),
        versionCount: versions.length || undefined, currentVersionCreated: versions.find(v => v.VersionStages?.includes('AWSCURRENT'))?.CreatedDate
    };
}

async function lambdaMetadata(arn, optional) {
    if (!arn?.startsWith('arn:aws:lambda:' + regionAccount + 'function:')) return {};
    const base = arn.split(':').slice(0, 7).join(':');
    const tags = await optional('Function tags', () => lambdaClient.send(new ListTagsCommand({ Resource: base })));
    const policy = await optional('Function policy', async () => {
        try {
            return await lambdaClient.send(new GetPolicyCommand({ FunctionName: arn }));
        } catch (error) {
            if (error.name === 'ResourceNotFoundException') return {};
            throw error;
        }
    });
    return { functionOwnership: ownership(tags.Tags), invocationPolicy: policySummary(policy.Policy) };
}

async function managedPolicies(arns, optional) {
    const policies = [];
    for (const arn of arns || []) {
        if (!arn.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':policy/')) continue;
        const tags = await listAllPages(Marker => optional('Policy tags', async () => {
            const page = await iamClient.send(new ListPolicyTagsCommand({ PolicyArn: arn, Marker }));
            return { tags: page.Tags, nextToken: page.IsTruncated ? page.Marker : undefined };
        }), p => p.tags);
        policies.push({ arn, ...ownership(tags) });
    }
    return policies;
}

async function actionInventory(agentId, agentVersion, optional) {
    const groups = await listAllPages(nextToken => optional('Action groups', () =>
        bedrockAgentClient.send(new ListAgentActionGroupsCommand({ agentId, agentVersion, nextToken }))), page => page.actionGroupSummaries);
    const results = [];
    for (const item of groups) {
        const result = await optional('Action group details', () => bedrockAgentClient.send(new GetAgentActionGroupCommand({
            agentId, agentVersion, actionGroupId: item.actionGroupId
        })));
        const detail = result.agentActionGroup || item;
        const functionArn = detail.actionGroupExecutor?.lambda;
        results.push({
            agentVersion,
            id: item.actionGroupId, name: detail.actionGroupName, state: detail.actionGroupState,
            executor: functionArn ? 'Lambda' : detail.actionGroupExecutor?.customControl || detail.parentActionSignature || 'Unknown',
            functions: detail.functionSchema?.functions?.map(f => f.name), functionArn,
            ...await lambdaMetadata(functionArn, optional)
        });
    }
    return results;
}

async function resourcePolicy(resourceArn, optional) {
    const result = await optional('AgentCore policy', async () => {
        try {
            return await core.send(new CorePolicy({ resourceArn }));
        } catch (error) {
            if (error.name === 'ResourceNotFoundException') return {};
            throw error;
        }
    });
    return policySummary(result.policy);
}

module.exports = { ownership, creator, actionInventory, managedPolicies, inspectExpiry, secretMetadata, resourcePolicy, lambdaMetadata };
