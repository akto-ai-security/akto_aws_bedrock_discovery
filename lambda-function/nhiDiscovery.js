const { runtimeIndex } = require('./nhiRuntime');
const { createHash } = require('node:crypto');
const { GetUserCommand, ListAccessKeysCommand, GetAccessKeyLastUsedCommand, ListServiceSpecificCredentialsCommand } = require('@aws-sdk/client-iam');
const { listAllPages, getAgentRuntimeMetadata } = require('./traceDiscovery');
const { buildGatewayDiscoveryMessage } = require('./gatewayMessageBuilder');
const { listAllGateways, buildGatewayProfile, mcpHostname, getGatewayDetail, listGatewayTargets, getGatewayTargetDetail, extractGatewayIdFromArn } = require('./gatewayDiscovery');
const {
    GetWorkloadIdentityCommand, GetApiKeyCredentialProviderCommand, GetOauth2CredentialProviderCommand, ListTagsForResourceCommand: CoreTags
} = require('@aws-sdk/client-bedrock-agentcore-control');
const { ownership, creator, knowledgeBases, actionInventory, managedPolicies, secretMetadata, resourcePolicy, lambdaMetadata } = require('./nhiMetadata');
const { AWS_ACCOUNT_ID, AWS_REGION, NHI_RUNTIME, ENABLE_NHI_DISCOVERY, TIME_SAFETY_MARGIN_MS, iamClient, bedrockAgentCoreControlClient: core } = require('./config');
const { getRoleSecurityProfile } = require('./iamPermissions');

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

async function linkedUser(userArn, declared, observed, optional, add) {
    const UserName = userArn.split('/').pop();
    if (!userArn.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':user/') || !/^[a-zA-Z0-9_+=,.@-]{1,64}$/.test(UserName)) return;
    const { User } = await optional('IAM user', () => iamClient.send(new GetUserCommand({ UserName })));
    if (User?.Arn !== userArn) return;
    const details = { ...ownership(User.Tags), principal: userArn };
    async function list(Command, field, params = {}) {
        return listAllPages(async Marker => {
            const page = await optional(field, () => iamClient.send(new Command({ ...params, UserName, Marker })));
            return { items: page[field], nextToken: page.IsTruncated ? page.Marker : undefined };
        }, page => page.items);
    }
    const keys = await list(ListAccessKeysCommand, 'AccessKeyMetadata');
    const serviceKeys = await list(ListServiceSpecificCredentialsCommand, 'ServiceSpecificCredentials', { ServiceName: 'bedrock.amazonaws.com' });
    let matched = false;
    for (const key of [...keys, ...serviceKeys]) {
        const service = Boolean(key.ServiceSpecificCredentialId);
        const id = service ? key.ServiceSpecificCredentialId : key.AccessKeyId;
        if (!id || key.UserName !== UserName || (service && key.ServiceName !== 'bedrock.amazonaws.com')) continue;
        const event = observed?.get(id);
        if (!declared && !event) continue;
        const last = service ? {} : (await optional('Access key activity', () =>
            iamClient.send(new GetAccessKeyLastUsedCommand({ AccessKeyId: id })))).AccessKeyLastUsed || {};
        const type = service ? 'Bedrock API key' : 'IAM access key';
        const source = userArn + '#' + createHash('sha256').update(id).digest('hex');
        add(source, type, 'AWS IAM', event ? 'CloudTrail caller' : 'Declared IAM user', {
            ...details, credentialType: type, keyIdSuffix: id.slice(-4), credentialStatus: key.Status,
            createdAt: key.CreateDate, credentialExpiry: key.ExpirationDate, lastUsedService: last.ServiceName,
            lastUsedAt: last.LastUsedDate, ...event
        });
        if (event) matched = true;
    }
    if (observed?.size && !matched) add(userArn, 'IAM user', 'AWS IAM', 'CloudTrail caller', {
        ...details, ...[...observed.values()].sort((a,b) => b.time.localeCompare(a.time))[0]
    });
}

async function collect(entry, resource, arn, tags, timeLeft, loadActivity) {
    const { resourceType: type, resourceId: id, executionRoleArn: executionRole } = entry;
    const isClassic = type === 'AGENT';
    const isHarness = type === 'HARNESS';
    const isRuntime = type === 'RUNTIME';
    const warnings = new Set();
    const gateways = [];
    const remoteMcpServers = [];
    const identities = new Map();
    const targets = [];
    const secrets = new Map();
    async function lookupSecret(secretArn) {
        if (!secrets.has(secretArn)) secrets.set(secretArn, await secretMetadata(secretArn, optional));
        return secrets.get(secretArn);
    }
    function hasTime() {
        if (timeLeft() > TIME_SAFETY_MARGIN_MS) return true;
        warnings.add('NHI budget exhausted');
        return false;
    }
    async function optional(label, request, failed) {
        if (!hasTime()) return {};
        try {
            return await request();
        } catch (error) {
            warnings.add(label + ': ' + error.name);
            return failed ? failed(error) : {};
        }
    }
    const coreOwner = async resourceArn => ownership((await optional('AgentCore tags', () =>
        core.send(new CoreTags({ resourceArn })))).tags);
    const resourceOwner = ownership(tags);
    const context = { ownership: resourceOwner };
    function add(source, identityType, provider, evidence, details) {
        if (!source?.includes(':' + AWS_ACCOUNT_ID + ':')) {
            warnings.add('Missing or external reference');
            return;
        }
        const binding = { evidence, knowledgeBase: details.knowledgeBase, secretReferences: details.secretReferences, functionArn: details.functionArn, gatewayArn: details.gatewayArn, targetId: details.targetId,
            runtimeArn: details.runtimeArn, scope: details.scope, mcpHost: details.mcpHost };
        const existing = identities.get(source);
        if (existing) {
            if (details.mcpHost && !existing.mcpServerHost) {
                existing.mcpServerHost = details.mcpHost;
                existing.usedFor = 'MCP_SERVER';
            }
            existing.metadata.bindings.push(binding);
            return;
        }
        identities.set(source, {
            source, identityName: details.keyIdSuffix ? 'Key ID …' + details.keyIdSuffix : source.split(/[/:]/).pop(), identityType,
            sourceType: isClassic ? 'AWS_BEDROCK' : 'AWS_AGENTCORE',
            deviceId: arn,
            owner: details.owner && details.owner !== 'Unknown' ?
                (details.owner.includes('@') ? { email: details.owner } : { name: details.owner }) : undefined,
            hash: createHash('sha256').update(source).digest('hex'), contextSource: 'AGENTIC',
            usedFor: details.mcpHost ? 'MCP_SERVER' : 'AI_AGENT',
            mcpServerHost: details.mcpHost,
            metadata: { accountId: AWS_ACCOUNT_ID, region: AWS_REGION, provider, evidence, bindings: [binding], hashKind: 'AWS_RESOURCE_ARN', ...details }
        });
    }
    async function role(arn, evidence, details = {}) {
        if (!arn?.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':role/')) {
            warnings.add('Missing or external role');
            return;
        }
        const prefix = details.gatewayArn ? 'gateway' : isClassic ? 'bedrock' : arn === executionRole && isHarness ? 'harness' : 'runtime';
        const summary = await optional('IAM policies', () => getRoleSecurityProfile(arn, prefix));
        const profile = summary.nhi || {};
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
            ...details, ...ownership(profile.roleTags), principals: profile.principals, managedPolicyArns: profile.managedPolicyArns,
            identityStatements: profile.identityStatements, policyOwners, policySecretReferences
        });
    }
    async function provider(ref, oauth, detail, evidence) {
        const name = ref.providerArn.split('/').pop();
        const Command = oauth ? GetOauth2CredentialProviderCommand : GetApiKeyCredentialProviderCommand;
        const vault = 'arn:aws:bedrock-agentcore:' + regionAccount + 'token-vault/default/';
        const providerPath = oauth ? 'oauth2credentialprovider/' : 'apikeycredentialprovider/';
        if (ref.providerArn !== vault + providerPath + name) {
            warnings.add('External or unsupported credential provider');
            return;
        }
        const data = await optional('Provider metadata', () => core.send(new Command({ name })), error => ({
            inspection: ['AccessDeniedException', 'AccessDenied'].includes(error.name) ? 'Provider access denied' : 'Provider lookup failed'
        }));
        const storage = await lookupSecret((data.apiKeySecretArn || data.clientSecretArn)?.secretArn);
        const providerOwner = await coreOwner(ref.providerArn);
        add(ref.providerArn, oauth ? 'OAuth provider' : 'API key', 'AgentCore Identity', evidence, {
            gatewayArn: detail.gatewayArn, targetId: detail.targetId, mcpHost: detail.mcpHost,
            ...storage, inspection: data.inspection || storage.inspection, ...providerOwner, scope: ref.scopes?.join(', '), grantType: ref.grantType,
            credentialType: oauth ? 'OAUTH' : 'API_KEY', credentialTypeSource: 'AgentCore provider type',
            credentialSource: data.apiKeySecretSource || data.clientSecretSource, vendor: data.credentialProviderVendor,
            secretPurpose: oauth ? 'OAuth client secret' : 'API key'
        });
    }
    await role(executionRole, type + ' execution role');
    if (isClassic) {
        const version = resource.agentVersion || 'DRAFT';
        context.actionGroups = await actionInventory(id, version, optional);
        for (const kb of await knowledgeBases(id, version, optional)) {
            await role(kb.roleArn, 'Knowledge base service role', { knowledgeBase: kb.knowledgeBase });
        }
    }
    const runtimeId = resource.environment?.agentCoreRuntimeEnvironment?.agentRuntimeId;
    const runtime = isRuntime ? resource : runtimeId ? await getAgentRuntimeMetadata(runtimeId) : undefined;
    if (runtimeId && !runtime) warnings.add('Harness runtime unavailable');
    async function workload(identity, evidence, details) {
        if (!identity?.startsWith('arn:aws:bedrock-agentcore:' + regionAccount + 'workload-identity-directory/default/')) return;
        const result = await optional('Workload identity', () => core.send(new GetWorkloadIdentityCommand({ name: identity.split('/').pop() })));
        add(identity, 'Workload identity', 'AgentCore Identity', evidence, {
            ...details, ...await coreOwner(identity), createdAt: result.createdTime, updatedAt: result.lastUpdatedTime
        });
    }
    if (runtime) {
        context.runtimeArn = runtime.agentRuntimeArn || arn;
        context.runtimePolicy = await resourcePolicy(context.runtimeArn, optional);
        context.runtimeIdentity = runtime.workloadIdentityDetails?.workloadIdentityArn;
        await workload(context.runtimeIdentity, 'Runtime configuration', { runtimeArn: context.runtimeArn });
        if (runtime.roleArn && runtime.roleArn !== executionRole) await role(runtime.roleArn, 'Runtime role');
    }
    const gatewayTools = isHarness ? resource.tools || [] : [];
    for (const tool of gatewayTools) {
        if (!hasTime()) break;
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
        const mcpHost = details.protocolType === 'MCP' ? mcpHostname(details.gatewayUrl) || undefined : undefined;
        const gateway = { mcpHost,
            gateway: details.name || gatewayId, gatewayArn, gatewayRole: details.roleArn, gatewayOwner: (await coreOwner(gatewayArn)).owner,
            inboundAuth: details.authorizerType, gatewayPolicy: await resourcePolicy(gatewayArn, optional),
            gatewayIdentity: details.workloadIdentityDetails?.workloadIdentityArn
        };
        gateways.push({ ...gateway, alias, selectors: (resource.allowedTools || []).filter(s => s === '*' || s.startsWith('@' + alias + '/')) });
        await workload(gateway.gatewayIdentity, 'Gateway configuration', { gatewayArn, mcpHost });
        if (details.roleArn) await role(details.roleArn, 'Gateway service role', { gatewayArn, mcpHost });
        const items = await listGatewayTargets(gatewayId, {
            useCache: false, onError: error => warnings.add('Gateway targets: ' + error.name)
        });
        for (const item of items) {
            if (!hasTime()) break;
            const result = await getGatewayTargetDetail(gatewayId, item.targetId);
            if (!result) warnings.add('Target details unavailable');
            const target = result || item;
            const mcp = target.targetConfiguration?.mcp || {};
            const prefix = '@' + alias + '/' + target.name + '___';
            const selectors = (resource.allowedTools || []).filter(s => s === '*' || s === '@' + alias + '/*' || s.startsWith(prefix));
            const detail = {
                gatewayArn, targetType: Object.keys(mcp)[0] || item.targetType,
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
                await provider(ref, Boolean(value.oauthCredentialProvider), { ...detail, mcpHost: detail.mcpHost || mcpHost }, 'Gateway target configuration');
            }
        }
    }
    const declared = tags?.['akto:nhi-iam-user']?.trim();
    const users = new Map();
    if (declared) users.set(declared, new Map());
    if (NHI_RUNTIME) {
        for (const tool of [...(context.actionGroups || []), ...targets]) {
            if (!tool.executionRoleArn || tool.state === 'DISABLED' || tool.selectors === 'No explicit match') continue;
            await role(tool.executionRoleArn, 'Lambda execution role', {
                functionArn: tool.functionArn, secretReferences: tool.secretReferences, gatewayArn: tool.gatewayArn, targetId: tool.targetId
            });
        }
        const audit = await loadActivity(optional);
        for (const asset of new Set([arn, context.runtimeArn])) {
            for (const [user, events] of audit.callers.get(asset) || []) {
                if (!users.has(user)) users.set(user, new Map());
                for (const [id, event] of events) {
                    const previous = users.get(user).get(id);
                    if (!previous || previous.time < event.time) users.get(user).set(id, event);
                }
            }
        }
        for (const warning of audit.warnings) warnings.add(warning);
        for (const [source, row] of identities) {
            row.metadata.bindings.push(...await audit.activity(source, optional, warnings));
        }
    }
    if (users.size > 20) warnings.add('Additional IAM callers omitted');
    for (const [user, events] of [...users].slice(0, 20)) {
        if (!hasTime()) break;
        await linkedUser(user, user === declared, events, optional, add);
    }
    context.creator = await creator(arn, type, optional);
    return { ...context, gateways, remoteMcpServers, gatewayTargets: targets,
        nhiSchemaVersion: 1, nhiIdentities: [...identities.values()], discoveryWarnings: [...warnings] };
}

function createNhiEnrichment(timeLeft) {
    if (!ENABLE_NHI_DISCOVERY) return;
    let remaining = 25;
    let snapshot;
    const loadActivity = optional => snapshot ||= runtimeIndex(optional);
    return {
        due: entry => remaining > 0 && !(entry.nhiRefreshAt > Date.now()),
        async discoverGateways(entries, messages) {
            const harnessMap = {};
            for (const entry of Object.values(entries)) {
                for (const id of entry.gatewayIds || []) {
                    (harnessMap[id] ||= []).push({ harnessId: entry.resourceId, harnessName: entry.resourceName });
                }
            }
            for (const { gatewayId } of await listAllGateways()) {
                if (timeLeft() <= TIME_SAFETY_MARGIN_MS) break;
                const key = 'gateway-' + gatewayId;
                if (entries[key]?.nhiRefreshAt > Date.now()) continue;
                try {
                    const gateway = await getGatewayDetail(gatewayId, { useCache: false });
                    if (!gateway || gateway.gatewayArn !== 'arn:aws:bedrock-agentcore:' + regionAccount + 'gateway/' + gatewayId) continue;
                    const profile = await buildGatewayProfile(gateway, { harnessMap, useCache: false });
                    const message = buildGatewayDiscoveryMessage(profile);
                    message.publishToGuardrails = false;
                    if (gateway.protocolType !== 'MCP') {
                        const tags = JSON.parse(message.tag);
                        delete tags['mcp-server'];
                        message.tag = JSON.stringify(tags);
                    }
                    const entry = { resourceType: 'GATEWAY', resourceId: gatewayId, resourceName: profile.name,
                        nhiRefreshAt: Date.now() + 6 * 3600000 };
                    messages.push(message);
                    entries[key] = entry;
                } catch (error) {
                    console.warn('Gateway discovery deferred', gatewayId, error.name);
                }
            }
        },
        async enrich(message, entry, resource, arn, tags) {
            if (!['AGENT', 'HARNESS', 'RUNTIME'].includes(entry.resourceType)) return;
            if (remaining <= 0 || timeLeft() <= TIME_SAFETY_MARGIN_MS) return;
            remaining--;
            entry.nhiRefreshAt = Date.now() + 3600000;
            try {
                const extra = await collect(entry, resource, arn, tags, timeLeft, loadActivity);
                if (entry.resourceType === 'HARNESS') entry.gatewayIds = extra.gateways.map(g => extractGatewayIdFromArn(g.gatewayArn));
                const discovery = JSON.parse(message.requestPayload);
                const enriched = { ...message, publishToGuardrails: false,
                    requestPayload: JSON.stringify({ ...discovery, ...extra }),
                    tag: JSON.stringify({ ...JSON.parse(message.tag),
                        source: 'AWS_BEDROCK', 'discovery-type': 'METADATA_ONLY', 'nhi-schema': '1',
                        'bedrock-identity-arn': arn, 'bedrock-owner': extra.ownership.owner,
                        'bedrock-created-by': extra.ownership.declaredCreator || '',
                        'bedrock-cloudtrail-creator': extra.creator?.principal || '' }) };
                if (Buffer.byteLength(JSON.stringify(enriched)) > 950000) throw new RangeError('Oversized discovery');
                Object.assign(message, enriched);
                if (!extra.discoveryWarnings.length) entry.nhiRefreshAt = Date.now() + 6 * 3600000;
            } catch (error) {
                console.warn('NHI enrichment deferred', entry.resourceId, error.name);
            }
        }
    };
}

module.exports = { createNhiEnrichment };
