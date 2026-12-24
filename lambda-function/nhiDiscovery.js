const { createHash } = require('node:crypto');
const { GetObjectCommand, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getAgentMetadata, getBedrockAgentTags } = require('./discovery');
const { getHarnessMetadata, getAgentRuntimeMetadata } = require('./traceDiscovery');
const { mcpHostname, getGatewayDetail, listGatewayTargets, getGatewayTargetDetail, extractGatewayIdFromArn } = require('./gatewayDiscovery');
const { sendToDataIngestionService } = require('./aktoClient');
const {
    GetWorkloadIdentityCommand, GetApiKeyCredentialProviderCommand, GetOauth2CredentialProviderCommand, ListTagsForResourceCommand: CoreTags
} = require('@aws-sdk/client-bedrock-agentcore-control');
const { GetRoleCommand } = require('@aws-sdk/client-iam');
const { inventoryResources, ownership, creator, actionInventory, managedPolicies, secretMetadata,
    modelMetadata, resourcePolicy, lambdaMetadata, taskMetadata } = require('./nhiMetadata');
const {
    AWS_ACCOUNT_ID, AWS_REGION, MARKERS_BUCKET_NAME, MARKERS_PREFIX, TIME_SAFETY_MARGIN_MS,
    s3Client, bedrockAgentCoreControlClient: core, iamClient
} = require('./config');
const { buildAgentMessage: classic } = require('./messageBuilder');
const { buildAgentMessage: harness } = require('./traceMessageBuilder');
const { getRoleSecurityProfile } = require('./iamPermissions');

const key = MARKERS_PREFIX + 'nhi/' + AWS_ACCOUNT_ID + '/' + AWS_REGION + '.json';
const refreshInterval = 6 * 3600 * 1000;
const regionAccount = AWS_REGION + ':' + AWS_ACCOUNT_ID + ':';

function tools(mcp) {
    const schemaTools = mcp.lambda?.toolSchema || mcp.mcpServer?.mcpToolSchema;
    const names = (schemaTools?.inlinePayload || []).map(t => t.name);
    names.push(...(mcp.connector?.enabled || []));
    const schema = mcp.openApiSchema?.inlinePayload;
    let serviceHost;
    if (schema) {
        try {
            const spec = JSON.parse(schema);
            serviceHost = mcpHostname(spec.servers?.[0]?.url) || undefined;
            for (const path of Object.values(spec.paths || {})) {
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
    return { tools: names.join(', ').slice(0, 4096) || 'Unknown', serviceHost };
}

async function collect({ type, id, name: listedName }, timeLeft) {
    const isClassic = type === 'AGENT';
    const isHarness = type === 'HARNESS';
    const isRuntime = type === 'RUNTIME';
    const isAgent = isClassic || isHarness || isRuntime;
    const isModel = type === 'CUSTOM_MODEL' || type === 'IMPORTED_MODEL';
    const metadata = await (isClassic ? getAgentMetadata(id) : isHarness ? getHarnessMetadata(id) : isRuntime ? getAgentRuntimeMetadata(id) : {});
    const standaloneArn = type === 'GATEWAY' ? 'arn:aws:bedrock-agentcore:' + regionAccount + 'gateway/' + id : id;
    const resource = metadata || {};
    const fallback = isClassic ? 'bedrock:' + regionAccount + 'agent/' :
        'bedrock-agentcore:' + regionAccount + (isHarness ? 'harness/' : 'runtime/');
    const arn = !isAgent ? standaloneArn : resource.agentArn || resource.arn || resource.agentRuntimeArn || 'arn:aws:' + fallback + id;
    const name = resource.agentName || resource.harnessName || resource.agentRuntimeName || listedName || id;
    const executionRole = resource.agentResourceRoleArn || resource.executionRoleArn || resource.roleArn;
    const model = resource.foundationModel || resource.model?.bedrockModelConfig?.modelId;
    const agentType = !isAgent ? type : isClassic ? 'BEDROCK_AGENT' : isHarness ? 'AGENTCORE_AGENT' : 'AGENTCORE_RUNTIME';
    const warnings = new Set();
    if (!metadata) warnings.add('Resource details unavailable');
    const gateways = [];
    const remoteMcpServers = [];
    const identities = [];
    const targets = [];
    const secrets = new Map();
    async function lookupSecret(secretArn) {
        if (!secrets.has(secretArn)) secrets.set(secretArn, await secretMetadata(secretArn, optional));
        return secrets.get(secretArn);
    }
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
    const coreOwner = async resourceArn => ownership((await optional('AgentCore tags', () =>
        core.send(new CoreTags({ resourceArn })))).tags);
    const resourceOwner = isClassic ? ownership(await getBedrockAgentTags(id)) :
        isModel ? await modelMetadata(arn, optional) : type === 'ECS_TASK' ? {} : await coreOwner(arn);
    const context = {
        ownership: resourceOwner, creator: await creator(arn, optional),
        modelOwnership: await modelMetadata(model, optional)
    };
    const common = { agentOwner: isAgent ? resourceOwner.owner : undefined, executionRole, model, resourceArn: arn,
        harnessArn: isHarness ? arn : undefined };
    function add(source, identityType, provider, evidence, details) {
        if (!source?.includes(':' + AWS_ACCOUNT_ID + ':')) {
            warnings.add('Missing or external reference');
            return;
        }
        identities.push({
            source, identityName: source.split(/[/:]/).pop(), identityType,
            sourceType: isClassic || isModel ? 'AWS_BEDROCK' : type === 'ECS_TASK' ? 'AWS_ECS' : 'AWS_AGENTCORE',
            agentType, agentName: isAgent ? name : undefined, deviceId: arn,
            owner: details.owner && details.owner !== 'Unknown' ?
                (details.owner.includes('@') ? { email: details.owner } : { name: details.owner }) : undefined,
            hash: createHash('sha256').update(source).digest('hex'), contextSource: 'AGENTIC',
            usedFor: details.mcpHost ? 'MCP_SERVER' : isAgent ? 'AI_AGENT' : 'OTHER',
            mcpServerHost: details.mcpHost,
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
        if (profile.policyReadErrors?.length) warnings.add('Incomplete role policy reads');
        if (profile.statementsTruncated) warnings.add('Partial role statement summary');
        const policyOwners = await managedPolicies(profile.managedPolicyArns, optional);
        const policySecretReferences = [];
        for (const stmt of profile.identityStatements || []) {
            if (stmt.effect !== 'Allow' || !stmt.actions.some(a => /^(secretsmanager:|\*$)/i.test(a))) continue;
            for (const reference of stmt.resources) {
                if (!reference.startsWith('arn:aws:secretsmanager:' + regionAccount + 'secret:') || /[?*$]/.test(reference)) continue;
                if (policySecretReferences.some(s => s.secretArn === reference)) continue;
                if (policySecretReferences.length >= 10) {
                    warnings.add('Additional policy secret references in statements');
                    break;
                }
                policySecretReferences.push(await lookupSecret(reference));
            }
        }
        add(arn, 'IAM role', 'AWS IAM', evidence, {
            ...details, ...ownership(result.Role?.Tags), ...profile, policyOwners, policySecretReferences
        });
    }
    async function provider(ref, oauth, detail, evidence) {
        const name = ref.providerArn.split('/').pop();
        const Command = oauth ? GetOauth2CredentialProviderCommand : GetApiKeyCredentialProviderCommand;
        const vault = 'arn:aws:bedrock-agentcore:' + regionAccount + 'token-vault/default/';
        const providerPath = oauth ? 'oauth2credentialprovider/' : 'apikeycredentialprovider/';
        const data = ref.providerArn === vault + providerPath + name ? await optional('Provider metadata', () =>
            core.send(new Command({ name }))) : {};
        const storage = await lookupSecret((data.apiKeySecretArn || data.clientSecretArn)?.secretArn);
        const providerOwner = ref.providerArn === arn ? resourceOwner : await coreOwner(ref.providerArn);
        add(ref.providerArn, oauth ? 'OAuth provider' : 'API key', 'AgentCore Identity', evidence, {
            ...detail, ...storage, ...providerOwner, scope: ref.scopes?.join(', '), grantType: ref.grantType,
            credentialType: oauth ? 'OAUTH' : 'API_KEY', credentialTypeSource: 'AgentCore provider type',
            credentialSource: data.apiKeySecretSource || data.clientSecretSource, vendor: data.credentialProviderVendor,
            secretPurpose: oauth ? 'OAuth client secret' : 'API key'
        });
    }
    if (isAgent) await role(executionRole, type + ' execution role');
    if (isClassic) context.agentVersions = await actionInventory(id, optional, role, executionRole);
    if (type === 'ECS_TASK') {
        context.task = await taskMetadata(arn, optional, role, add);
        context.ownership = { owner: context.task?.owner, ownerTag: context.task?.ownerTag };
    }
    if (type === 'WORKLOAD') {
        const workload = await optional('Workload identity', () => core.send(new GetWorkloadIdentityCommand({ name })));
        add(arn, 'Workload identity', 'AgentCore Identity', 'Workload identity inventory', {
            ...resourceOwner, createdAt: workload.createdTime, updatedAt: workload.lastUpdatedTime
        });
    }
    if (type === 'API_KEY' || type === 'OAUTH') {
        await provider({ providerArn: arn }, type === 'OAUTH', {}, 'Credential provider inventory');
    }
    const runtimeId = resource.environment?.agentCoreRuntimeEnvironment?.agentRuntimeId;
    const runtime = isRuntime ? resource : runtimeId ? await getAgentRuntimeMetadata(runtimeId) : undefined;
    if (runtimeId && !runtime) warnings.add('Harness runtime unavailable');
    if (runtime) {
        context.runtimeArn = runtime.agentRuntimeArn || arn;
        context.runtimePolicy = await resourcePolicy(context.runtimeArn, optional);
        context.runtimeIdentity = runtime.workloadIdentityDetails?.workloadIdentityArn;
        if (context.runtimeIdentity) add(context.runtimeIdentity, 'Workload identity', 'AgentCore Identity',
            'Runtime configuration', { runtimeArn: context.runtimeArn, ...await coreOwner(context.runtimeIdentity) });
        if (runtime.roleArn && runtime.roleArn !== executionRole) await role(runtime.roleArn, 'Runtime role');
    }
    const gatewayTools = type === 'GATEWAY' ? [{ name, config: { agentCoreGateway: { gatewayArn: arn } } }] :
        isHarness ? resource.tools || [] : [];
    for (const tool of gatewayTools) {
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
            gateway: details.name || gatewayId, gatewayArn, gatewayRole: details.roleArn, gatewayOwner: (await coreOwner(gatewayArn)).owner,
            inboundAuth: details.authorizerType, gatewayPolicy: await resourcePolicy(gatewayArn, optional),
            gatewayIdentity: details.workloadIdentityDetails?.workloadIdentityArn
        };
        gateways.push({ ...gateway, alias, selectors: (resource.allowedTools || []).filter(s => s === '*' || s.startsWith('@' + alias + '/')) });
        if (gateway.gatewayIdentity) add(gateway.gatewayIdentity, 'Workload identity', 'AgentCore Identity',
            'Gateway configuration', { gatewayArn, ...await coreOwner(gateway.gatewayIdentity) });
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
                target: target.name, targetId: item.targetId, status: target.status, ...tools(mcp),
                selectors: selectors.join(', ') || 'No explicit match', functionArn: mcp.lambda?.lambdaArn,
                authentication: (target.credentialProviderConfigurations || []).map(c => c.credentialProviderType).join(', ') || 'Unknown'
            };
            Object.assign(detail, await lambdaMetadata(detail.functionArn, optional));
            targets.push(detail);
            for (const config of target.credentialProviderConfigurations || []) {
                const value = config.credentialProvider || {};
                const ref = value.apiKeyCredentialProvider || value.oauthCredentialProvider;
                if (!ref?.providerArn) continue;
                await provider(ref, Boolean(value.oauthCredentialProvider), detail, 'Gateway target configuration');
            }
        }
    }
    const build = isRuntime || isHarness ? harness : classic;
    const message = build({
        resourceType: type, arn, foundationModel: model, agentStatus: resource.agentStatus || resource.status,
        agentId: id, agentName: name, harnessId: id, harnessName: name, runtimeId: id, runtimeName: name,
        agentResourceRoleArn: executionRole, executionRoleArn: executionRole
    }, false);
    message.publishToGuardrails = false;
    message.tag = JSON.stringify({ ...JSON.parse(message.tag), agentType, 'discovery-type': 'NHI_METADATA' });
    message.requestPayload = JSON.stringify({
        ...JSON.parse(message.requestPayload), nhiSchemaVersion: 1, nhiIdentities: identities,
        ...context, gateways, remoteMcpServers, gatewayTargets: targets, discoveryWarnings: [...warnings]
    });
    return message;
}

async function refreshNhi(inventory, timeLeft, sendTimeLeft) {
    const location = { Bucket: MARKERS_BUCKET_NAME, Key: key };
    const stats = { eligible: inventory.size, sent: 0, failed: 0, partial: 0 };
    if (timeLeft() <= TIME_SAFETY_MARGIN_MS) return stats;
    await inventoryResources(inventory, timeLeft, stats);
    stats.eligible = inventory.size;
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
            if (Buffer.byteLength(JSON.stringify(message)) > 950000) throw new RangeError('Oversized NHI snapshot');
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
