const { ListAgentAliasesCommand, ListAgentVersionsCommand, GetAgentVersionCommand,
    ListAgentActionGroupsCommand, GetAgentActionGroupCommand } = require('@aws-sdk/client-bedrock-agent');
const { ListCustomModelsCommand, ListImportedModelsCommand, GetResourcePolicyCommand: ModelPolicy, ListTagsForResourceCommand } = require('@aws-sdk/client-bedrock');
const { ListGatewaysCommand, ListWorkloadIdentitiesCommand, ListApiKeyCredentialProvidersCommand,
    ListOauth2CredentialProvidersCommand, GetResourcePolicyCommand: CorePolicy } = require('@aws-sdk/client-bedrock-agentcore-control');
const { ListTaskDefinitionsCommand, DescribeTaskDefinitionCommand } = require('@aws-sdk/client-ecs');
const { LookupEventsCommand } = require('@aws-sdk/client-cloudtrail');
const { GetPolicyCommand, ListTagsCommand } = require('@aws-sdk/client-lambda');
const { ListPolicyTagsCommand } = require('@aws-sdk/client-iam');
const { GetResourcePolicyCommand, DescribeSecretCommand, ListSecretVersionIdsCommand } = require('@aws-sdk/client-secrets-manager');
const { parsePolicyDocument, toArray } = require('./iamPermissions');
const { listAllPages } = require('./traceDiscovery');
const { AWS_ACCOUNT_ID, AWS_REGION, NHI_TASK_FAMILY, NHI_SECRET_PREFIX, NHI_CREATOR_HISTORY,
    bedrockAgentClient, bedrockClient, bedrockAgentCoreControlClient: core, iamClient, lambdaClient,
    ecsClient, secretsClient, trailClient, TIME_SAFETY_MARGIN_MS } = require('./config');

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

async function inventoryResources(inventory, timeLeft, stats) {
    const sources = [
        [core, ListGatewaysCommand, 'items', 'GATEWAY', x => x.gatewayId],
        [core, ListWorkloadIdentitiesCommand, 'workloadIdentities', 'WORKLOAD', x => x.workloadIdentityArn],
        [core, ListApiKeyCredentialProvidersCommand, 'credentialProviders', 'API_KEY', x => x.credentialProviderArn],
        [core, ListOauth2CredentialProvidersCommand, 'credentialProviders', 'OAUTH', x => x.credentialProviderArn],
        [bedrockClient, ListCustomModelsCommand, 'modelSummaries', 'CUSTOM_MODEL', x => x.modelArn],
        [bedrockClient, ListImportedModelsCommand, 'modelSummaries', 'IMPORTED_MODEL', x => x.modelArn]
    ];
    if (NHI_TASK_FAMILY) sources.push([ecsClient, ListTaskDefinitionsCommand, 'taskDefinitionArns', 'ECS_TASK', x => x,
        { familyPrefix: NHI_TASK_FAMILY, status: 'ACTIVE', sort: 'DESC' }]);
    for (const [client, Command, field, type, getId, args] of sources) {
        let nextToken;
        do {
            if (timeLeft() <= TIME_SAFETY_MARGIN_MS) return;
            try {
                const page = await client.send(new Command({ ...args, nextToken }));
                for (const x of page[field] || []) {
                    const id = getId(x);
                    if (!id || (type === 'ECS_TASK' && !id.startsWith('arn:aws:ecs:' + regionAccount + 'task-definition/' + NHI_TASK_FAMILY + ':'))) continue;
                    inventory.set(type + '/' + id, { type, id, name: x.name || x.modelName || id.split('/').pop() });
                }
                nextToken = page.nextToken;
            } catch (error) {
                (stats.inventoryWarnings ||= []).push(type + ': ' + error.name);
                break;
            }
        } while (nextToken);
    }
}

async function creator(arn, optional) {
    if (!NHI_CREATOR_HISTORY || !arn) return undefined;
    const result = await optional('Creator history', () => trailClient.send(new LookupEventsCommand({
        LookupAttributes: [{ AttributeKey: 'ResourceName', AttributeValue: arn }], MaxResults: 50
    })));
    const event = result.Events?.find(e => /^(Create|Register|Import)/.test(e.EventName) &&
        e.Resources?.some(r => r.ResourceName === arn));
    if (event) return { principal: event.Username, eventName: event.EventName, time: event.EventTime };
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

async function actionInventory(agentId, optional, role, executionRole) {
    const pages = (Command, args, field) => listAllPages(nextToken => optional(Command.name,
        () => bedrockAgentClient.send(new Command({ agentId, ...args, nextToken }))), p => p[field]);
    const aliases = await pages(ListAgentAliasesCommand, {}, 'agentAliasSummaries');
    const versions = await pages(ListAgentVersionsCommand, {}, 'agentVersionSummaries');
    const results = [];
    const all = new Set(['DRAFT', ...versions.map(v => v.agentVersion),
        ...aliases.flatMap(a => (a.routingConfiguration || []).map(r => r.agentVersion))]);
    for (const agentVersion of all) {
        if (!agentVersion) continue;
        const routes = aliases.filter(a => a.routingConfiguration?.some(r => r.agentVersion === agentVersion));
        const entry = { agentVersion, aliases: routes.map(a => a.agentAliasName), actionGroups: [] };
        results.push(entry);
        if (agentVersion !== 'DRAFT') {
            const detail = await optional('Agent version', () => bedrockAgentClient.send(new GetAgentVersionCommand({ agentId, agentVersion })));
            const version = detail.agentVersion;
            entry.model = version?.foundationModel;
            entry.role = version?.agentResourceRoleArn;
            if (entry.role && entry.role !== executionRole) await role(entry.role, 'Version execution role', { agentVersion });
        }
        const groups = await pages(ListAgentActionGroupsCommand, { agentVersion }, 'actionGroupSummaries');
        for (const item of groups) {
            const result = await optional('Action group details', () => bedrockAgentClient.send(new GetAgentActionGroupCommand({
                agentId, agentVersion, actionGroupId: item.actionGroupId
            })));
            const detail = result.agentActionGroup || item;
            const functionArn = detail.actionGroupExecutor?.lambda;
            entry.actionGroups.push({
                id: item.actionGroupId, name: detail.actionGroupName, state: detail.actionGroupState,
                executor: functionArn ? 'Lambda' : detail.actionGroupExecutor?.customControl || detail.parentActionSignature || 'Unknown',
                functions: detail.functionSchema?.functions?.map(f => f.name), functionArn,
                ...await lambdaMetadata(functionArn, optional)
            });
        }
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

async function modelMetadata(resourceARN, optional) {
    if (!resourceARN?.startsWith('arn:aws:bedrock:' + regionAccount)) return undefined;
    const result = await optional('Model tags', () => bedrockClient.send(new ListTagsForResourceCommand({ resourceARN })));
    const metadata = ownership(result.tags);
    if (resourceARN.startsWith('arn:aws:bedrock:' + regionAccount + 'custom-model/')) {
        const response = await optional('Custom model policy', async () => {
            try {
                return await bedrockClient.send(new ModelPolicy({ resourceArn: resourceARN }));
            } catch (error) {
                if (error.name === 'ResourceNotFoundException') return {};
                throw error;
            }
        });
        metadata.resourcePolicy = policySummary(response.resourcePolicy);
    }
    return metadata;
}

async function taskMetadata(arn, optional, role, add) {
    if (!NHI_TASK_FAMILY || !arn.startsWith('arn:aws:ecs:' + regionAccount + 'task-definition/' + NHI_TASK_FAMILY + ':')) return;
    const result = await optional('Task definition', () => ecsClient.send(new DescribeTaskDefinitionCommand({ taskDefinition: arn, include: ['TAGS'] })));
    const task = result.taskDefinition || {};
    if (task.taskRoleArn) await role(task.taskRoleArn, 'ECS task role');
    if (task.executionRoleArn) await role(task.executionRoleArn, 'ECS execution role');
    const references = [];
    for (const c of task.containerDefinitions || []) {
        const refs = [...(c.secrets || []), ...(c.logConfiguration?.secretOptions || [])];
        if (c.repositoryCredentials?.credentialsParameter) refs.push({ valueFrom: c.repositoryCredentials.credentialsParameter });
        for (const ref of refs) {
            const source = ref.valueFrom?.split(':').slice(0, 7).join(':');
            if (!source?.startsWith(secretBase) && !source?.startsWith('arn:aws:ssm:' + regionAccount + 'parameter/')) continue;
            references.push({ container: c.name, source });
            const storage = source.startsWith(secretBase) ? await secretMetadata(source, optional) : { storage: 'SSM Parameter Store' };
            add(source, 'Credential reference', storage.storage, 'ECS task configuration', { container: c.name, ...storage });
        }
    }
    return { ...ownership(result.tags), references, taskRole: task.taskRoleArn, executionRole: task.executionRoleArn };
}

module.exports = { inventoryResources, ownership, creator, actionInventory, managedPolicies, secretMetadata,
    modelMetadata, resourcePolicy, lambdaMetadata, taskMetadata };
