const { createHash } = require('node:crypto');
const { GetRoleCommand, GetUserCommand, ListAccessKeysCommand, GetAccessKeyLastUsedCommand,
    ListServiceSpecificCredentialsCommand } = require('@aws-sdk/client-iam');
const { ListAgentActionGroupsCommand, GetAgentActionGroupCommand, ListAgentKnowledgeBasesCommand, GetKnowledgeBaseCommand,
    ListDataSourcesCommand, GetDataSourceCommand } = require('@aws-sdk/client-bedrock-agent');
const { GetWorkloadIdentityCommand, GetApiKeyCredentialProviderCommand, GetOauth2CredentialProviderCommand, ListTagsForResourceCommand,
    ListGatewayTargetsCommand } = require('@aws-sdk/client-bedrock-agentcore-control');
const { GetFunctionConfigurationCommand } = require('@aws-sdk/client-lambda');
const { DescribeSecretCommand, GetSecretValueCommand } = require('@aws-sdk/client-secrets-manager');
const { listAllPages, getAgentRuntimeMetadata } = require('./traceDiscovery');
const { getGatewayDetail, getGatewayTargetDetail, extractGatewayIdFromArn } = require('./gatewayDiscovery');
const { lookupHistory, trailDetail, recentSessions, secretUses, vaultUses, activityFor } = require('./nhiRuntime');
const { AWS_ACCOUNT_ID, AWS_REGION, ENABLE_NHI_DISCOVERY, NHI_READ_VALUES, NHI_SECRET_PREFIX,
    TIME_SAFETY_MARGIN_MS, iamClient, lambdaClient, secretsClient, bedrockAgentClient,
    bedrockAgentCoreControlClient: core } = require('./config');

const regionAccount = `${AWS_REGION}:${AWS_ACCOUNT_ID}:`;
const coreBase = `arn:aws:bedrock-agentcore:${regionAccount}`;
const secretBase = `arn:aws:secretsmanager:${regionAccount}secret:`;
const vaultReference = /arn:aws:bedrock-agentcore:[a-z0-9-]+:[0-9]+:token-vault\/default\/(apikey|oauth2)credentialprovider\/[a-zA-Z0-9_.-]+/g;
const SECRET_TYPES = ['API key', 'OAuth provider', 'Stored secret'];
const KEY_FIELDS = ['source', 'identityName', 'identityType', 'sourceType', 'usedFor'];
const MISSES_BEFORE_REMOVED = 2;
const MISSES_BEFORE_FORGOTTEN = 4;
const VALUE_HASH = 'SECRET_VALUE_SHA256';
const CREDENTIAL_FIELDS = ['api_key_value', 'client_secret', 'clientSecret', 'access_token', 'apiKey', 'api_key', 'token'];

function tagValue(tags, ...keys) {
    const entries = Array.isArray(tags) ? tags.map(t => [t.Key, t.Value]) : Object.entries(tags || {});
    for (const key of keys) {
        const value = entries.find(([name]) => name?.toLowerCase() === key)?.[1];
        if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 160);
    }
}

const ownerTag = tags => tagValue(tags, 'owner', 'owneremail', 'applicationowner', 'maintainer', 'team');

function hostname(endpoint) {
    try {
        const url = new URL(endpoint);
        return /^https?:$/.test(url.protocol) ? url.hostname : undefined;
    } catch {
        return undefined;
    }
}

function serviceHostOf(mcp) {
    try {
        return hostname(mcp.mcpServer?.endpoint || JSON.parse(mcp.openApiSchema?.inlinePayload || '{}').servers?.[0]?.url);
    } catch {
        return undefined;
    }
}

function secretRefs(variables) {
    return Object.values(variables || {}).filter(value => typeof value === 'string' && value.startsWith(secretBase) &&
        /^[\w+=.@/-]+-[a-zA-Z0-9]{6}$/.test(value.slice(secretBase.length)));
}

function globPattern(value) {
    return new RegExp(`^${value.split('*').map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
}

function allowsTool(selectors, server, target) {
    return (selectors || []).some(selector => {
        if (selector === '*' || selector === server) return true;
        if (!selector.startsWith('@')) return false;
        const [serverPattern, tool] = selector.slice(1).split('/');
        if (!globPattern(serverPattern).test(server)) return false;
        if (!tool || !target) return true;
        const prefix = `${target}___`;
        const [literal, ...wildcards] = tool.split('*');
        return literal.startsWith(prefix) || (wildcards.length > 0 && prefix.startsWith(literal));
    });
}

function epochSeconds(value) {
    const seconds = Math.floor(Date.parse(value) / 1000);
    return seconds > 0 && seconds <= 2147483647 ? seconds : 0;
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

const inspectable = secretArn => secretArn?.startsWith(`${secretBase}bedrock-agentcore-identity!default/`) ||
    secretArn?.startsWith(secretBase + NHI_SECRET_PREFIX);

function parseJson(text) {
    try {
        const data = JSON.parse(text);
        return data && typeof data === 'object' && !Array.isArray(data) ? data : undefined;
    } catch {
        return undefined;
    }
}

function embeddedExpiry(token, declared) {
    const parts = token.split('.');
    const value = declared ?? (parts.length === 3 ? parseJson(Buffer.from(parts[1], 'base64url').toString('utf8'))?.exp : undefined);
    if (typeof value === 'string') return epochSeconds(value);
    return Number.isSafeInteger(value) && value > 0 && value <= 2147483647 ? value : 0;
}

async function fingerprintOf(secretArn) {
    try {
        const { SecretString } = await secretsClient.send(new GetSecretValueCommand({ SecretId: secretArn }));
        if (!SecretString) return;
        const data = parseJson(SecretString);
        const strings = Object.values(data || {}).filter(value => typeof value === 'string' && value);
        const token = !data ? SecretString.trim()
            : CREDENTIAL_FIELDS.map(field => data[field]).find(value => typeof value === 'string' && value) ||
                (strings.length === 1 ? strings[0] : SecretString);
        if (token) return { hash: sha256(token), expiresAt: embeddedExpiry(token, data?.expires_at) };
    } catch (error) {
        console.warn('Secret fingerprint unavailable', error.name);
    }
}

async function workloadIssuances(optional) {
    const latest = new Map();
    for (const eventName of ['GetWorkloadAccessToken', 'GetWorkloadAccessTokenForJWT', 'GetWorkloadAccessTokenForUserId']) {
        let token;
        for (let page = 0; page < 5; page++) {
            const { Events = [], NextToken } = await lookupHistory('EventName', eventName, optional, 'Workload token issuance', { NextToken: token });
            for (const { eventSource, requestParameters, eventTime } of Events.map(trailDetail)) {
                const name = requestParameters?.workloadName;
                if (eventSource === 'bedrock-agentcore.amazonaws.com' && name && !(latest.get(name) >= eventTime)) latest.set(name, eventTime);
            }
            token = NextToken;
            if (!token) break;
        }
    }
    return latest;
}

async function creator(arn, type, optional) {
    const eventName = { AGENT: 'CreateAgent', HARNESS: 'CreateHarness', RUNTIME: 'CreateAgentRuntime' }[type];
    const eventSource = type === 'AGENT' ? 'bedrock.amazonaws.com' : 'bedrock-agentcore.amazonaws.com';
    const id = arn.split('/').pop();
    for (const value of [arn, id]) {
        const { Events } = await lookupHistory('ResourceName', value, optional, 'Creator history');
        if (!Events) return;
        const event = Events.find(e => e.EventName === eventName && e.Resources?.some(r =>
            r.ResourceName === arn || (r.ResourceName === id && e.EventSource === eventSource)));
        if (event?.Username) return event.Username;
    }
}

async function collect(entry, resource, arn, tags, timeLeft, loaders) {
    const type = entry.resourceType;
    const warnings = new Set();
    const rows = new Map();

    function hasTime() {
        if (timeLeft() > TIME_SAFETY_MARGIN_MS) return true;
        warnings.add('NHI budget exhausted');
        return false;
    }

    async function optional(label, request) {
        if (!hasTime()) return {};
        try {
            return await request();
        } catch (error) {
            warnings.add(`${label}: ${error.name}`);
            return {};
        }
    }

    const coreOwner = async resourceArn => ownerTag((await optional('AgentCore tags', () =>
        core.send(new ListTagsForResourceCommand({ resourceArn })))).tags);

    function add(source, identityType, { identityName, mcpHost, owner, expiresAt, ...details } = {}) {
        if (!source?.includes(`:${AWS_ACCOUNT_ID}:`)) {
            warnings.add('Missing or external reference');
            return;
        }
        const existing = rows.get(source);
        if (existing) {
            if (mcpHost && !existing.mcpServerHost) Object.assign(existing, { usedFor: 'MCP_SERVER', mcpServerHost: mcpHost });
            return;
        }
        rows.set(source, {
            source, identityName: identityName || source.split(/[/:]/).pop(), identityType,
            sourceType: type === 'AGENT' ? 'AWS_BEDROCK' : 'AWS_AGENTCORE',
            deviceId: arn, agentName: entry.resourceName, contextSource: 'AGENTIC',
            hash: createHash('sha256').update(source).digest('hex'),
            usedFor: mcpHost ? 'MCP_SERVER' : 'AI_AGENT', mcpServerHost: mcpHost,
            expiryDate: epochSeconds(expiresAt),
            metadata: { accountId: AWS_ACCOUNT_ID, region: AWS_REGION, hashKind: 'AWS_RESOURCE_ARN',
                owner, ownerType: owner && 'Identity owner', ...details }
        });
    }

    async function role(roleArn, links) {
        if (!roleArn?.startsWith(`arn:aws:iam::${AWS_ACCOUNT_ID}:role/`)) {
            warnings.add('Missing or external role');
            return;
        }
        const { Role } = await optional('IAM role', () =>
            iamClient.send(new GetRoleCommand({ RoleName: roleArn.split('/').pop() })));
        const sessions = await loaders.sessions(roleArn, optional);
        add(roleArn, 'IAM role', { ...links, owner: ownerTag(Role?.Tags), createdAt: Role?.CreateDate,
            sessions: sessions.length ? sessions : undefined,
            lastIssuedAt: sessions[0]?.issuedAt, sessionExpiry: sessions[0]?.expiresAt });
    }

    async function functionRole(functionArn, links) {
        if (!functionArn?.startsWith(`arn:aws:lambda:${regionAccount}function:`)) return;
        const { Role, Environment } = await optional('Function role', () =>
            lambdaClient.send(new GetFunctionConfigurationCommand({ FunctionName: functionArn })));
        const secrets = secretRefs(Environment?.Variables);
        if (Role) await role(Role, { ...links, secretArn: secrets[0] });
        for (const secretArn of secrets) await storedSecret(secretArn, links);
    }

    async function workload(identityArn, links) {
        if (!identityArn?.startsWith(`${coreBase}workload-identity-directory/default/`)) return;
        const name = identityArn.split('/').pop();
        const { createdTime } = await optional('Workload identity', () => core.send(new GetWorkloadIdentityCommand({ name })));
        add(identityArn, 'Workload identity', { ...links, owner: await coreOwner(identityArn), createdAt: createdTime,
            lastIssuedAt: (await loaders.issuances(optional)).get(name) });
    }

    async function userKeys(userArn) {
        const UserName = userArn.split('/').pop();
        if (!userArn.startsWith(`arn:aws:iam::${AWS_ACCOUNT_ID}:user/`)) return;
        const { User } = await optional('IAM user', () => iamClient.send(new GetUserCommand({ UserName })));
        if (User?.Arn !== userArn) return;
        const owner = ownerTag(User.Tags);
        const { AccessKeyMetadata = [] } = await optional('Access keys', () => iamClient.send(new ListAccessKeysCommand({ UserName })));
        const { ServiceSpecificCredentials = [] } = await optional('Bedrock API keys', () =>
            iamClient.send(new ListServiceSpecificCredentialsCommand({ UserName, ServiceName: 'bedrock.amazonaws.com' })));
        for (const key of [...AccessKeyMetadata, ...ServiceSpecificCredentials]) {
            const id = key.ServiceSpecificCredentialId || key.AccessKeyId;
            const { AccessKeyLastUsed } = key.AccessKeyId ? await optional('Access key activity', () =>
                iamClient.send(new GetAccessKeyLastUsedCommand({ AccessKeyId: id }))) : {};
            add(`${userArn}#${createHash('sha256').update(id).digest('hex')}`,
                key.ServiceSpecificCredentialId ? 'Bedrock API key' : 'IAM access key',
                { identityName: `Key ID …${id.slice(-4)}`, owner, principal: userArn, credentialStatus: key.Status,
                    createdAt: key.CreateDate, expiresAt: key.ExpirationDate, lastUsedAt: AccessKeyLastUsed?.LastUsedDate });
        }
    }

    async function secret(secretArn) {
        if (!inspectable(secretArn)) return { secretArn };
        const data = await optional('Secret metadata', () =>
            secretsClient.send(new DescribeSecretCommand({ SecretId: secretArn })));
        return { secretArn, owner: ownerTag(data.Tags), expiresAt: tagValue(data.Tags, 'expiresat', 'tokenexpiry'),
            declaredType: tagValue(data.Tags, 'credentialtype'),
            rotationEnabled: data.RotationEnabled, secretLastRotated: data.LastRotatedDate, secretLastAccessed: data.LastAccessedDate,
            secretLastChanged: data.LastChangedDate && new Date(data.LastChangedDate).toISOString(),
            secretNextRotation: data.NextRotationDate };
    }

    async function storedSecret(secretArn, links) {
        if (!secretArn?.startsWith(secretBase)) return;
        add(secretArn, 'Stored secret', { ...links, ...await secret(secretArn),
            identityName: secretArn.slice(secretBase.length).replace(/-[a-zA-Z0-9]{6}$/, '') });
    }

    async function provider(ref, oauth, links) {
        const name = ref.providerArn.split('/').pop();
        const path = oauth ? 'oauth2credentialprovider' : 'apikeycredentialprovider';
        if (ref.providerArn !== `${coreBase}token-vault/default/${path}/${name}`) {
            warnings.add('External or unsupported credential provider');
            return;
        }
        const Command = oauth ? GetOauth2CredentialProviderCommand : GetApiKeyCredentialProviderCommand;
        const data = await optional('Provider metadata', () => core.send(new Command({ name })));
        const stored = await secret((data.apiKeySecretArn || data.clientSecretArn)?.secretArn);
        add(ref.providerArn, oauth ? 'OAuth provider' : 'API key',
            { ...stored, ...links, scope: ref.scopes?.join(', '), createdAt: data.createdTime,
                clientId: Object.values(data.oauth2ProviderConfigOutput || {})[0]?.clientId,
                owner: await coreOwner(ref.providerArn) || stored.owner });
    }

    await role(entry.executionRoleArn);
    const linkedUser = tags?.['akto:nhi-iam-user']?.trim();
    if (linkedUser) await userKeys(linkedUser);

    if (type === 'AGENT') {
        const agentId = entry.resourceId;
        const agentVersion = resource.agentVersion || 'DRAFT';
        const knowledgeBases = await listAllPages(nextToken => optional('Knowledge base associations', () =>
            bedrockAgentClient.send(new ListAgentKnowledgeBasesCommand({ agentId, agentVersion, nextToken }))),
        page => page.agentKnowledgeBaseSummaries);
        for (const { knowledgeBaseId, knowledgeBaseState } of knowledgeBases) {
            if (knowledgeBaseState === 'DISABLED') continue;
            const { knowledgeBase } = await optional('Knowledge base', () =>
                bedrockAgentClient.send(new GetKnowledgeBaseCommand({ knowledgeBaseId })));
            if (knowledgeBase?.knowledgeBaseArn === `arn:aws:bedrock:${regionAccount}knowledge-base/${knowledgeBaseId}`) {
                const links = { target: knowledgeBase.name };
                await role(knowledgeBase.roleArn, links);
                for (const store of Object.values(knowledgeBase.storageConfiguration || {})) {
                    await storedSecret(store?.credentialsSecretArn, links);
                }
                const sources = await listAllPages(nextToken => optional('Knowledge base sources', () =>
                    bedrockAgentClient.send(new ListDataSourcesCommand({ knowledgeBaseId, nextToken }))),
                page => page.dataSourceSummaries);
                for (const { dataSourceId } of sources) {
                    const { dataSource } = await optional('Knowledge base source', () =>
                        bedrockAgentClient.send(new GetDataSourceCommand({ knowledgeBaseId, dataSourceId })));
                    for (const source of Object.values(dataSource?.dataSourceConfiguration || {})) {
                        await storedSecret(source?.sourceConfiguration?.credentialsSecretArn, links);
                    }
                }
            }
        }
        const actionGroups = await listAllPages(nextToken => optional('Action groups', () =>
            bedrockAgentClient.send(new ListAgentActionGroupsCommand({ agentId, agentVersion, nextToken }))),
        page => page.actionGroupSummaries);
        for (const { actionGroupId } of actionGroups) {
            const { agentActionGroup } = await optional('Action group details', () =>
                bedrockAgentClient.send(new GetAgentActionGroupCommand({ agentId, agentVersion, actionGroupId })));
            if (agentActionGroup?.actionGroupState !== 'DISABLED') await functionRole(agentActionGroup?.actionGroupExecutor?.lambda);
        }
    }

    const runtimeId = resource.environment?.agentCoreRuntimeEnvironment?.agentRuntimeId;
    const runtime = type === 'RUNTIME' ? resource : runtimeId && await getAgentRuntimeMetadata(runtimeId);
    if (runtimeId && !runtime) warnings.add('Harness runtime unavailable');
    if (runtime) {
        await workload(runtime.workloadIdentityDetails?.workloadIdentityArn);
        if (runtime.roleArn && runtime.roleArn !== entry.executionRoleArn) await role(runtime.roleArn);
    }

    for (const secretArn of new Set([...secretRefs(resource.environmentVariables), ...secretRefs(runtime?.environmentVariables)])) {
        await storedSecret(secretArn);
    }

    for (const tool of (type === 'HARNESS' && resource.tools) || []) {
        const remote = tool.config?.remoteMcp;
        if (remote && allowsTool(resource.allowedTools, tool.name)) {
            const host = hostname(remote.url);
            for (const [providerArn, kind] of Object.values(remote.headers || {}).join(' ').matchAll(vaultReference)) {
                await provider({ providerArn }, kind === 'oauth2', { target: tool.name, serviceHost: host, mcpHost: host });
            }
        }
        const gatewayArn = tool.config?.agentCoreGateway?.gatewayArn;
        if (!gatewayArn || !hasTime()) continue;
        if (!gatewayArn.startsWith(`${coreBase}gateway/`)) {
            warnings.add('External gateway');
            continue;
        }
        const gatewayId = extractGatewayIdFromArn(gatewayArn);
        const found = await getGatewayDetail(gatewayId, { useCache: false });
        const gateway = found?.gatewayArn === gatewayArn ? found : {};
        if (!gateway.gatewayArn) warnings.add('Gateway details unavailable');
        const gatewayHost = gateway.protocolType === 'MCP' ? hostname(gateway.gatewayUrl) : undefined;
        const via = { gateway: gateway.name || gatewayId };
        await workload(gateway.workloadIdentityDetails?.workloadIdentityArn, { ...via, mcpHost: gatewayHost });
        if (gateway.roleArn) await role(gateway.roleArn, { ...via, mcpHost: gatewayHost });
        const targets = await listAllPages(nextToken => optional('Gateway targets', () =>
            core.send(new ListGatewayTargetsCommand({ gatewayIdentifier: gatewayId, nextToken }))), page => page.items);
        for (const { targetId } of targets) {
            if (!hasTime()) break;
            const target = await getGatewayTargetDetail(gatewayId, targetId);
            if (!target) {
                warnings.add('Target details unavailable');
                continue;
            }
            const mcp = target.targetConfiguration?.mcp || {};
            if (!allowsTool(resource.allowedTools, tool.name, target.name)) continue;
            const links = { ...via, target: target.name, serviceHost: serviceHostOf(mcp) };
            await functionRole(mcp.lambda?.lambdaArn, { ...links, mcpHost: gatewayHost });
            for (const { credentialProvider = {} } of target.credentialProviderConfigurations || []) {
                const ref = credentialProvider.apiKeyCredentialProvider || credentialProvider.oauthCredentialProvider;
                if (ref?.providerArn) {
                    await provider(ref, Boolean(credentialProvider.oauthCredentialProvider),
                        { ...links, mcpHost: hostname(mcp.mcpServer?.endpoint) || gatewayHost });
                }
            }
        }
    }

    const owner = ownerTag(tags);
    const declaredCreator = tagValue(tags, 'createdby');
    const trailCreator = await creator(arn, type, optional);
    const uses = rows.size ? [...await loaders.vaultUses(optional)] : [];
    const secretArns = [...rows.values()].map(row => row.metadata.secretArn).filter(Boolean);
    for (const secretArn of new Set(secretArns)) uses.push(...await loaders.secretUses(secretArn, optional));
    const fingerprints = new Map();
    for (const row of rows.values()) {
        const { metadata } = row;
        const viaTool = SECRET_TYPES.includes(row.identityType) && (metadata.gateway || row.mcpServerHost);
        row.usedFor = viaTool ? 'MCP_SERVER' : 'AI_AGENT';
        if (!viaTool) delete row.mcpServerHost;
        const activity = activityFor(row, uses);
        if (activity.length) metadata.activity = activity;
        if (!metadata.owner) {
            metadata.owner = owner || declaredCreator || trailCreator;
            metadata.ownerType = metadata.owner && (owner ? 'Workload owner' : 'Creator');
        }
        if (metadata.owner?.includes('@')) row.owner = { email: metadata.owner };
        if (!NHI_READ_VALUES || !SECRET_TYPES.includes(row.identityType) || !inspectable(metadata.secretArn)) continue;
        const previous = entry.nhiKeys?.find(key => key.source === row.source)?.fingerprint;
        const changedAt = metadata.secretLastChanged;
        let found = previous;
        if (!changedAt || previous?.changedAt !== changedAt) {
            const read = await loaders.fingerprint(metadata.secretArn);
            if (read) found = { ...read, changedAt };
        }
        if (!found) continue;
        delete metadata.secretLastAccessed;
        row.hash = found.hash;
        row.expiryDate ||= found.expiresAt;
        fingerprints.set(row.source, found);
        metadata.hashKind = VALUE_HASH;
    }
    return { owner, declaredCreator, trailCreator, nhiIdentities: [...rows.values()], fingerprints, discoveryWarnings: [...warnings] };
}

function trackRemovals(entry, rows, fingerprints, complete, arn) {
    const current = new Set(rows.map(row => row.source));
    const removed = [];
    const known = [];
    for (const { missed = 0, fingerprint, ...key } of entry.nhiKeys || []) {
        if (current.has(key.source)) continue;
        const misses = complete ? missed + 1 : missed;
        if (misses < MISSES_BEFORE_FORGOTTEN) known.push({ ...key, fingerprint, missed: misses });
        if (complete && misses >= MISSES_BEFORE_REMOVED) {
            removed.push({ ...key, deviceId: arn, agentName: entry.resourceName, contextSource: 'AGENTIC', expiryDate: 0,
                hash: createHash('sha256').update(key.source).digest('hex'),
                metadata: { accountId: AWS_ACCOUNT_ID, region: AWS_REGION, hashKind: 'AWS_RESOURCE_ARN', credentialStatus: 'Removed' } });
        }
    }
    entry.nhiKeys = [...known, ...rows.map(row => ({
        ...Object.fromEntries(KEY_FIELDS.map(field => [field, row[field]])),
        fingerprint: fingerprints.get(row.source)
    }))];
    return removed;
}

function createNhiEnrichment(timeLeft) {
    if (!ENABLE_NHI_DISCOVERY) return;
    let remaining = 25;
    const cache = new Map();
    const once = (key, load) => cache.get(key) || cache.set(key, load()).get(key);
    const loaders = {
        issuances: optional => once('issuances', () => workloadIssuances(optional)),
        vaultUses: optional => once('vault', () => vaultUses(optional)),
        secretUses: (secretArn, optional) => once(secretArn, () => secretUses(secretArn, optional)),
        sessions: (roleArn, optional) => once(roleArn, () => recentSessions(roleArn, optional)),
        fingerprint: secretArn => once(`value:${secretArn}`, () => fingerprintOf(secretArn))
    };
    return {
        due: entry => remaining > 0 && !(entry.nhiRefreshAt > Date.now()),
        async enrich(message, entry, resource, arn, tags) {
            if (!['AGENT', 'HARNESS', 'RUNTIME'].includes(entry.resourceType)) return;
            if (remaining <= 0 || timeLeft() <= TIME_SAFETY_MARGIN_MS) return;
            remaining--;
            entry.nhiRefreshAt = Date.now() + 3600000;
            try {
                const { owner, declaredCreator, trailCreator, nhiIdentities, fingerprints, discoveryWarnings } =
                    await collect(entry, resource, arn, tags, timeLeft, loaders);
                const removed = trackRemovals(entry, nhiIdentities, fingerprints, !discoveryWarnings.length, arn);
                Object.assign(message, { publishToGuardrails: false,
                    requestPayload: JSON.stringify({ ...JSON.parse(message.requestPayload),
                        nhiIdentities: [...nhiIdentities, ...removed], discoveryWarnings }),
                    tag: JSON.stringify({ ...JSON.parse(message.tag),
                        source: 'AWS_BEDROCK', 'discovery-type': 'METADATA_ONLY', 'nhi-schema': '1',
                        'bedrock-identity-arn': arn, 'bedrock-owner': owner || 'Unknown',
                        'bedrock-created-by': declaredCreator || '',
                        'bedrock-cloudtrail-creator': trailCreator || '' }) });
                if (!discoveryWarnings.length) entry.nhiRefreshAt = Date.now() + 3600000;
            } catch (error) {
                console.warn('NHI enrichment deferred', entry.resourceId, error.name);
            }
        }
    };
}

module.exports = { createNhiEnrichment };
