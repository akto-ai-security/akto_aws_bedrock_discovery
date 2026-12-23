const { createHash } = require('node:crypto');
const { GetObjectCommand, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getAgentMetadata, getBedrockAgentTags } = require('./discovery');
const { getHarnessMetadata, getAgentRuntimeMetadata } = require('./traceDiscovery');
const { mcpHostname, getGatewayDetail, listGatewayTargets, getGatewayTargetDetail, extractGatewayIdFromArn } = require('./gatewayDiscovery');
const { sendToDataIngestionService } = require('./aktoClient');
const {
    GetApiKeyCredentialProviderCommand, GetOauth2CredentialProviderCommand, ListTagsForResourceCommand: CoreTags
} = require('@aws-sdk/client-bedrock-agentcore-control');
const { GetRoleCommand } = require('@aws-sdk/client-iam');
const { SecretsManagerClient, DescribeSecretCommand } = require('@aws-sdk/client-secrets-manager');
const {
    AWS_ACCOUNT_ID, AWS_REGION, MARKERS_BUCKET_NAME, MARKERS_PREFIX, TIME_SAFETY_MARGIN_MS,
    s3Client, bedrockAgentCoreControlClient: core, iamClient
} = require('./config');
const { buildAgentMessage: classic } = require('./messageBuilder');
const { buildAgentMessage: harness } = require('./traceMessageBuilder');
const { getRoleSecurityProfile } = require('./iamPermissions');

const secrets = new SecretsManagerClient({ region: AWS_REGION });
const key = MARKERS_PREFIX + 'nhi/' + AWS_ACCOUNT_ID + '/' + AWS_REGION + '.json';
const refreshInterval = 6 * 3600 * 1000;
const regionAccount = AWS_REGION + ':' + AWS_ACCOUNT_ID + ':';

function owner(tags = {}) {
    const fields = Array.isArray(tags) ? Object.fromEntries(tags.map(t => [t.Key, t.Value])) : tags;
    return fields.Owner || fields.owner || fields.OwnerEmail || fields.Team || 'Unknown';
}

function tools(mcp) {
    const schemaTools = mcp.lambda?.toolSchema || mcp.mcpServer?.mcpToolSchema;
    const names = (schemaTools?.inlinePayload || []).map(t => t.name);
    names.push(...(mcp.connector?.enabled || []));
    const schema = mcp.openApiSchema?.inlinePayload;
    if (schema) {
        try {
            for (const path of Object.values(JSON.parse(schema).paths || {})) {
                for (const [verb, op] of Object.entries(path)) {
                    if (/^(get|post|put|patch|delete|head|options)$/i.test(verb)) {
                        names.push(verb.toUpperCase() + ' ' + (op.operationId || 'unnamed'));
                    }
                }
            }
        } catch {
            names.push('Unparsed schema');
        }
    }
    return names.join(', ').slice(0, 4096) || 'Unknown';
}

async function collect({ type, id, name: listedName }, timeLeft) {
    const isClassic = type === 'AGENT';
    const isHarness = type === 'HARNESS';
    const metadata = await (isClassic ? getAgentMetadata(id) : isHarness ? getHarnessMetadata(id) : getAgentRuntimeMetadata(id));
    const resource = metadata || {};
    const fallback = isClassic ? 'bedrock:' + regionAccount + 'agent/' :
        'bedrock-agentcore:' + regionAccount + (isHarness ? 'harness/' : 'runtime/');
    const arn = resource.agentArn || resource.arn || resource.agentRuntimeArn || 'arn:aws:' + fallback + id;
    const name = resource.agentName || resource.harnessName || resource.agentRuntimeName || listedName || id;
    const executionRole = resource.agentResourceRoleArn || resource.executionRoleArn || resource.roleArn;
    const model = resource.foundationModel || resource.model?.bedrockModelConfig?.modelId;
    const agentType = isClassic ? 'BEDROCK_AGENT' : isHarness ? 'AGENTCORE_AGENT' : 'AGENTCORE_RUNTIME';
    const warnings = new Set();
    if (!metadata) warnings.add('Resource details unavailable');
    const gateways = [];
    const remoteMcpServers = [];
    const identities = [];
    const targets = [];
    function ensureTime() {
        if (timeLeft() <= TIME_SAFETY_MARGIN_MS) throw Error('NHI budget exhausted');
    }
    async function optional(label, request) {
        ensureTime();
        try {
            return await request();
        } catch (error) {
            warnings.add(label + ': ' + error.name);
            return {};
        }
    }
    const coreOwner = async resourceArn => owner((await optional('AgentCore tags', () =>
        core.send(new CoreTags({ resourceArn })))).tags);
    const agentOwner = isClassic ? owner(await getBedrockAgentTags(id)) : await coreOwner(arn);
    const common = { agentOwner, executionRole, model, resourceArn: arn, harnessArn: isHarness ? arn : undefined };
    function add(source, identityType, provider, evidence, details) {
        if (!source?.includes(':' + AWS_ACCOUNT_ID + ':')) {
            warnings.add('Missing or external reference');
            return;
        }
        identities.push({
            source, identityName: source.split(/[/:]/).pop(), identityType,
            sourceType: isClassic ? 'AWS_BEDROCK' : 'AWS_AGENTCORE',
            agentType, agentName: name, deviceId: arn,
            hash: createHash('sha256').update(source).digest('hex'), contextSource: 'AGENTIC', usedFor: 'AI_AGENT',
            metadata: { accountId: AWS_ACCOUNT_ID, region: AWS_REGION, provider, evidence, ...common, ...details }
        });
    }
    async function role(arn, evidence, details = {}) {
        if (!arn?.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':role/')) {
            warnings.add('Missing or external role');
            return;
        }
        const result = await optional('Role tags', () => iamClient.send(new GetRoleCommand({ RoleName: arn.split('/').pop() })));
        const profile = await optional('IAM policies', () => getRoleSecurityProfile(arn, 'iam'));
        add(arn, 'IAM role', 'AWS IAM', evidence, { ...details, owner: owner(result.Role?.Tags), ...profile });
    }
    async function secret(arn) {
        if (!arn) return { storage: 'Unknown' };
        const base = 'arn:aws:secretsmanager:' + regionAccount + 'secret:';
        if (!arn.startsWith(base + 'bedrock-agentcore-identity!default/')) {
            return { storage: 'AWS Secrets Manager', secretArn: arn, credentialType: 'Unknown' };
        }
        const data = await optional('Secret metadata', () => secrets.send(new DescribeSecretCommand({ SecretId: arn })));
        const declared = data.Tags?.find(t => t.Key === 'CredentialType')?.Value;
        return {
            storage: 'AWS Secrets Manager', secretArn: arn, secretOwner: owner(data.Tags),
            credentialType: /^(PAT|GitHubPAT|SlackBot|NotionOAuth|OAuth|API_KEY)$/i.test(declared) ? declared : 'Unknown',
            rotationEnabled: data.RotationEnabled?.toString(), lastRotated: data.LastRotatedDate?.toISOString(),
            secretLastAccessed: data.LastAccessedDate?.toISOString(), tokenExpiry: 'Unknown'
        };
    }
    await role(executionRole, type + ' execution role');
    for (const tool of isHarness ? resource.tools || [] : []) {
        ensureTime();
        const remote = tool.config?.remoteMcp;
        if (remote) {
            remoteMcpServers.push({
                name: tool.name, host: mcpHostname(remote.url),
                selectors: (resource.allowedTools || []).filter(s => s === '*' || s.startsWith('@' + tool.name + '/'))
            });
            continue;
        }
        const gatewayArn = tool.config?.agentCoreGateway?.gatewayArn;
        if (!gatewayArn) continue;
        if (!gatewayArn.startsWith('arn:aws:bedrock-agentcore:' + regionAccount + 'gateway/')) {
            warnings.add('External gateway');
            continue;
        }
        const alias = tool.name;
        const gatewayId = extractGatewayIdFromArn(gatewayArn);
        const g = await getGatewayDetail(gatewayId, { useCache: false });
        const details = g?.gatewayArn === gatewayArn ? g : {};
        if (!details.gatewayArn) warnings.add('Gateway details unavailable');
        const gateway = {
            gateway: details.name || gatewayId, gatewayArn, gatewayRole: details.roleArn, gatewayOwner: await coreOwner(gatewayArn),
            gatewayIdentity: details.workloadIdentityDetails?.workloadIdentityArn
        };
        gateways.push({ ...gateway, alias, selectors: (resource.allowedTools || []).filter(s => s === '*' || s.startsWith('@' + alias + '/')) });
        if (details.roleArn) await role(details.roleArn, 'Gateway service role', gateway);
        const items = await listGatewayTargets(gatewayId, {
            useCache: false, onError: error => warnings.add('Gateway targets: ' + error.name)
        });
        for (const item of items) {
            ensureTime();
            const result = await getGatewayTargetDetail(gatewayId, item.targetId);
            if (!result) warnings.add('Target details unavailable');
            const target = result || item;
            const mcp = target.targetConfiguration?.mcp || {};
            const prefix = '@' + alias + '/' + target.name + '___';
            const selectors = (resource.allowedTools || []).filter(s => s === '*' || s === '@' + alias + '/*' || s.startsWith(prefix));
            const detail = {
                ...gateway, targetType: Object.keys(mcp)[0] || item.targetType,
                mcpHost: mcpHostname(mcp.mcpServer?.endpoint) || undefined, connectorId: mcp.connector?.source?.connectorId,
                target: target.name, targetId: item.targetId, status: target.status, tools: tools(mcp),
                selectors: selectors.join(', ') || 'No explicit match', functionArn: mcp.lambda?.lambdaArn,
                authentication: (target.credentialProviderConfigurations || []).map(c => c.credentialProviderType).join(', ') || 'Unknown'
            };
            targets.push(detail);
            for (const config of target.credentialProviderConfigurations || []) {
                const value = config.credentialProvider || {};
                const ref = value.apiKeyCredentialProvider || value.oauthCredentialProvider;
                if (!ref?.providerArn) continue;
                const name = ref.providerArn.split('/').pop();
                const oauth = Boolean(value.oauthCredentialProvider);
                const Command = oauth ? GetOauth2CredentialProviderCommand : GetApiKeyCredentialProviderCommand;
                const vault = 'arn:aws:bedrock-agentcore:' + regionAccount + 'token-vault/default/';
                const providerPath = oauth ? 'oauth2credentialprovider/' : 'apikeycredentialprovider/';
                const data = ref.providerArn === vault + providerPath + name ? await optional('Provider metadata', () =>
                    core.send(new Command({ name }))) : {};
                const storage = await secret((data.apiKeySecretArn || data.clientSecretArn)?.secretArn);
                add(ref.providerArn, oauth ? 'OAuth provider' : 'API key', 'AgentCore Identity', 'Gateway target configuration', {
                    ...detail, ...storage, scope: ref.scopes?.join(', '), grantType: ref.grantType,
                    credentialSource: data.apiKeySecretSource || data.clientSecretSource, vendor: data.credentialProviderVendor,
                    secretPurpose: oauth ? 'OAuth client secret' : 'API key'
                });
            }
        }
    }
    const build = isClassic ? classic : harness;
    const message = build({
        resourceType: type, arn, foundationModel: model, agentStatus: resource.agentStatus || resource.status,
        agentId: id, agentName: name, harnessId: id, harnessName: name, runtimeId: id, runtimeName: name,
        agentResourceRoleArn: executionRole, executionRoleArn: executionRole
    }, false);
    message.publishToGuardrails = false;
    message.tag = JSON.stringify({ ...JSON.parse(message.tag), 'discovery-type': 'NHI_METADATA' });
    message.requestPayload = JSON.stringify({
        ...JSON.parse(message.requestPayload), nhiSchemaVersion: 1, nhiIdentities: identities,
        gateways, remoteMcpServers, gatewayTargets: targets, discoveryWarnings: [...warnings]
    });
    return message;
}

async function refreshNhi(inventory, timeLeft, sendTimeLeft) {
    const location = { Bucket: MARKERS_BUCKET_NAME, Key: key };
    const stats = { eligible: inventory.size, sent: 0, failed: 0, partial: 0 };
    if (!inventory.size || timeLeft() <= TIME_SAFETY_MARGIN_MS) return stats;
    let due = {};
    try {
        const response = await s3Client.send(new GetObjectCommand(location));
        due = JSON.parse(await response.Body.transformToString());
    } catch (error) {
        if (error.name !== 'NoSuchKey') stats.markerReadError = error.name;
    }
    const now = Date.now();
    const pending = [...inventory.keys()].filter(k => !(due[k] > now)).sort((a, b) => (due[a] || 0) - (due[b] || 0));
    const batchSize = 25;
    if (stats.markerReadError && pending.length > batchSize) {
        const offset = Math.floor(now / 600000) % Math.ceil(pending.length / batchSize) * batchSize;
        pending.sort();
        pending.push(...pending.splice(0, offset));
    }
    for (const k of pending.slice(0, batchSize)) {
        if (timeLeft() <= TIME_SAFETY_MARGIN_MS) break;
        try {
            const message = await collect(inventory.get(k), timeLeft);
            const result = await sendToDataIngestionService([message], sendTimeLeft);
            if (!result.sent) throw Error('NHI rejected');
            const partial = JSON.parse(message.requestPayload).discoveryWarnings.length > 0;
            if (partial) stats.partial++;
            due[k] = now + (partial ? 3600000 : refreshInterval);
            stats.sent++;
        } catch (error) {
            stats.failed++;
            due[k] = now + 600000;
            console.warn('NHI refresh failed', k, error.name);
        }
    }
    if (stats.sent || stats.failed) {
        const retained = Object.fromEntries(Object.entries(due).filter(([, ts]) => ts > now - refreshInterval));
        if (!stats.markerReadError) {
            try {
                await s3Client.send(new PutObjectCommand({ ...location, Body: JSON.stringify(retained), ContentType: 'application/json' }));
            } catch (error) {
                stats.markerWriteError = error.name;
            }
        }
    }
    return stats;
}

module.exports = { collect, refreshNhi };
