const assert = require('node:assert/strict');
const { test } = require('node:test');
const { load, invoke, awsError } = require('./harness');

const role = 'arn:aws:iam::1:role/test';
const core = 'arn:aws:bedrock-agentcore:us-east-1:1:';
const gatewayArn = core + 'gateway/demo';
const provider = core + 'token-vault/default/apikeycredentialprovider/linear';
const secretArn = 'arn:aws:secretsmanager:us-east-1:1:secret:integrations/linear-123456';
const agent = { agentId: 'A', agentName: 'orion', agentArn: 'arn:aws:bedrock:us-east-1:1:agent/A',
    agentResourceRoleArn: role, instruction: 'PRIVATE' };
const harness = { harnessId: 'H', harnessName: 'weather', arn: core + 'harness/H', executionRoleArn: role,
    tools: [{ name: 'lab', config: { agentCoreGateway: { gatewayArn } } }], allowedTools: ['@lab/maps___lookup'], systemPrompt: 'PRIVATE' };

function fixture(env = {}) {
    const state = { agents: [agent], agentMetadata: agent };
    const app = load(state, { ENABLE_NHI: 'true', ...env });
    const messages = [];
    global.fetch = async (_, opts) => {
        messages.push(...JSON.parse(opts.body).batchData);
        return { ok: true, json: async () => ({}) };
    };
    return { ...app, state, messages };
}

async function discover(modules, type = 'HARNESS') {
    const remaining = () => 200000;
    const nhi = modules('nhiDiscovery').createNhiEnrichment(remaining);
    if (type === 'AGENT') return (await modules('discovery').discoverAllNewAgents({}, remaining, nhi))[0];
    const config = modules('config');
    const send = config.bedrockAgentCoreControlClient.send;
    config.bedrockAgentCoreControlClient.send = async command => {
        if (command.constructor.name === 'ListHarnessesCommand') return { harnesses: type === 'HARNESS' ? [harness] : [] };
        if (command.constructor.name === 'ListAgentRuntimesCommand') return { agentRuntimes: type === 'RUNTIME' ? [{ agentRuntimeId: 'rt', agentRuntimeName: 'demo' }] : [] };
        return send(command);
    };
    return (await modules('traceDiscovery').discoverNewResources({}, remaining, nhi))[0];
}

const rowsOf = message => JSON.parse(message.requestPayload).nhiIdentities;

function gatewaySend(command) {
    switch (command.constructor.name) {
        case 'GetHarnessCommand': return { harness };
        case 'GetGatewayCommand': return { gatewayArn, roleArn: role, protocolType: 'MCP', gatewayUrl: 'https://demo.example/mcp' };
        case 'ListGatewayTargetsCommand': return { items: [{ targetId: 't' }] };
        case 'GetGatewayTargetCommand': return { name: 'maps',
            targetConfiguration: { mcp: { lambda: { lambdaArn: 'arn:aws:lambda:us-east-1:1:function:maps' } } },
            credentialProviderConfigurations: [{ credentialProvider: { apiKeyCredentialProvider: { providerArn: provider } } }] };
        case 'GetApiKeyCredentialProviderCommand': return { apiKeySecretArn: { secretArn } };
        default: return {};
    }
}

test('old stacks retain ordinary discovery without extra calls', async () => {
    const { handler, state, messages } = fixture({ ENABLE_NHI: 'false' });
    assert.equal((await invoke(handler)).statusCode, 200);
    assert.equal(messages.length, 1);
    assert.equal(JSON.parse(messages[0].requestPayload).nhiIdentities, undefined);
    assert.equal(state.awsCalls.ListAgentKnowledgeBasesCommand, undefined);
});

test('one discovery record carries flat identity rows and refreshes from the manifest', async () => {
    const { handler, state, messages } = fixture();
    await invoke(handler);
    await invoke(handler);
    assert.equal(messages.length, 1);
    const manifest = JSON.parse(state.manifest);
    manifest.discoveredAgents['agent-A'].nhiRefreshAt = 1;
    state.manifest = JSON.stringify(manifest);
    await invoke(handler);
    assert.equal(messages.length, 2);
    assert.equal(messages[0].publishToGuardrails, false);
    assert.equal(JSON.parse(messages[0].tag)['nhi-schema'], '1');
    const [row] = rowsOf(messages[0]);
    assert.equal(row.source, role);
    assert.equal(row.deviceId, agent.agentArn);
    assert.equal(row.agentName, 'orion');
    assert.equal(row.identityType, 'IAM role');
    assert.equal(row.sourceType, 'AWS_BEDROCK');
    assert.equal(row.metadata.hashKind, 'AWS_RESOURCE_ARN');
    assert.doesNotMatch(JSON.stringify(messages), /PRIVATE/);
});

test('an identity owner tag wins over the agent owner, creator tag and CloudTrail creator', async () => {
    const { config, state, modules } = fixture();
    state.tags = { CreatedBy: 'alice@example.com', Owner: 'Ops' };
    config.trailClient.send = async () => ({ Events: [{ EventName: 'CreateAgent', Resources: [{ ResourceName: agent.agentArn }], Username: 'deployer' }] });
    let message = await discover(modules, 'AGENT');
    const tags = JSON.parse(message.tag);
    assert.equal(tags['bedrock-owner'], 'Ops');
    assert.equal(tags['bedrock-created-by'], 'alice@example.com');
    assert.equal(tags['bedrock-cloudtrail-creator'], 'deployer');
    assert.equal(rowsOf(message)[0].metadata.ownerType, 'Workload owner');
    config.iamClient.send = async () => ({ Role: { Tags: [{ Key: 'Owner', Value: 'platform@example.com' }] } });
    message = await discover(modules, 'AGENT');
    assert.deepEqual(rowsOf(message)[0].owner, { email: 'platform@example.com' });
    assert.equal(rowsOf(message)[0].metadata.ownerType, 'Identity owner');
});

test('gateway credential providers become MCP identities with secret reference and declared expiry', async () => {
    const { config, modules } = fixture({ NHI_SECRET_PREFIX: 'integrations/' });
    config.bedrockAgentCoreControlClient.send = async command => gatewaySend(command);
    const calls = [];
    config.secretsClient.send = async command => {
        calls.push(command.constructor.name);
        return { Tags: [{ Key: 'ExpiresAt', Value: '2030-01-01T00:00:00Z' }, { Key: 'Other', Value: 'PRIVATE' }] };
    };
    const message = await discover(modules);
    const row = rowsOf(message).find(r => r.source === provider);
    assert.equal(row.identityType, 'API key');
    assert.equal(row.usedFor, 'MCP_SERVER');
    assert.equal(row.mcpServerHost, 'demo.example');
    assert.equal(row.metadata.secretArn, secretArn);
    assert.equal(row.expiryDate, Date.parse('2030-01-01T00:00:00Z') / 1000);
    assert.deepEqual(calls, ['DescribeSecretCommand', 'GetSecretValueCommand']);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('a secret prefix limits which secrets are described', async () => {
    for (const [prefix, described] of [['other/', false], ['integrations/', true], ['', true]]) {
        const { config, modules } = fixture({ NHI_SECRET_PREFIX: prefix });
        config.bedrockAgentCoreControlClient.send = async command => gatewaySend(command);
        let reads = 0;
        config.secretsClient.send = async () => { reads++; return { RotationEnabled: false }; };
        const row = rowsOf(await discover(modules)).find(r => r.source === provider);
        assert.equal(row.metadata.secretArn, secretArn);
        assert.equal(reads > 0, described, prefix);
    }
});

const keyRow = message => rowsOf(message).find(r => r.source === provider);
const fingerprintOf = value => require('node:crypto').createHash('sha256').update(value).digest('hex');

function valueFixture(env, read) {
    const app = fixture(env);
    app.config.bedrockAgentCoreControlClient.send = async command => gatewaySend(command);
    const reads = [];
    const secret = { changed: '2026-01-01T00:00:00Z' };
    app.config.secretsClient.send = async command => {
        if (command.constructor.name !== 'GetSecretValueCommand') {
            return { RotationEnabled: false, LastChangedDate: new Date(secret.changed), LastAccessedDate: new Date('2026-01-01') };
        }
        reads.push(command.input.SecretId);
        return { SecretString: read() };
    };
    return { ...app, reads, secret };
}

test('the same credential gets the same fingerprint however it is stored, and never leaves as a value', async () => {
    for (const stored of ['lin-PRIVATE', JSON.stringify({ api_key_value: 'lin-PRIVATE' }), JSON.stringify({ only: 'lin-PRIVATE' })]) {
        const { modules } = valueFixture({}, () => stored);
        const message = await discover(modules);
        assert.equal(keyRow(message).hash, fingerprintOf('lin-PRIVATE'));
        assert.equal(keyRow(message).metadata.hashKind, 'SECRET_VALUE_SHA256');
        assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
    }
});

test('expiry embedded in a secret value is reported', async () => {
    const jwt = ['{"alg":"RS256"}', '{"exp":1900000000}', 'sig'].map(part => Buffer.from(part).toString('base64url')).join('.');
    for (const [stored, expected] of [[jwt, 1900000000], [JSON.stringify({ api_key_value: jwt }), 1900000000],
        [JSON.stringify({ token: 'opaque', expires_at: '2030-01-01T00:00:00Z' }), 1893456000], ['opaque', 0]]) {
        const { modules } = valueFixture({}, () => stored);
        assert.equal(keyRow(await discover(modules)).expiryDate, expected);
    }
});

test('Scoped never reads secret values', async () => {
    const { modules, reads } = valueFixture({ ENABLE_NHI: 'Scoped' }, () => 'lin-PRIVATE');
    const row = keyRow(await discover(modules));
    assert.equal(row.metadata.hashKind, 'AWS_RESOURCE_ARN');
    assert.equal(reads.length, 0);
});

test('a value is read again only when the secret changes, and failures keep the last fingerprint', async () => {
    let value = 'lin-PRIVATE';
    let fail = false;
    const { modules, reads, secret } = valueFixture({}, () => {
        if (fail) throw awsError('ThrottlingException');
        return value;
    });
    const entry = { resourceType: 'HARNESS', resourceId: 'H', resourceName: 'weather', executionRoleArn: role };
    async function pass(tools = harness.tools) {
        const message = { requestPayload: '{}', tag: '{}' };
        await modules('nhiDiscovery').createNhiEnrichment(() => 200000).enrich(message, entry, { ...harness, tools }, harness.arn, {});
        return rowsOf(message).find(r => r.source === provider);
    }
    const first = await pass();
    assert.equal(first.hash, fingerprintOf('lin-PRIVATE'));
    assert.equal(first.metadata.secretLastAccessed, undefined);
    assert.equal((await pass()).hash, first.hash);
    assert.equal(reads.length, 1);

    fail = true;
    secret.changed = '2026-02-01T00:00:00Z';
    assert.equal((await pass()).hash, first.hash);
    fail = false;
    value = 'lin-ROTATED';
    assert.equal((await pass()).hash, fingerprintOf('lin-ROTATED'));
    assert.doesNotMatch(JSON.stringify(entry), /PRIVATE|ROTATED/);

    await pass([]);
    const removed = await pass([]);
    assert.equal(removed.metadata.credentialStatus, 'Removed');
    assert.equal(removed.hash, fingerprintOf(provider));
    assert.equal(removed.fingerprint, undefined);
});

test('the collector\'s own secret reads are not reported as activity', async () => {
    const { modules } = fixture({ AWS_LAMBDA_FUNCTION_NAME: 'akto-processor' });
    const event = session => ({ CloudTrailEvent: JSON.stringify({ awsRegion: 'us-east-1', recipientAccountId: '1',
        eventName: 'GetSecretValue', eventTime: '2026-01-01T00:00:00Z', requestParameters: { secretId: secretArn },
        userIdentity: { accessKeyId: 'ASIA1234', arn: `arn:aws:sts::1:assumed-role/test/${session}`,
            sessionContext: { sessionIssuer: { arn: role } } } }) });
    const config = modules('config');
    config.trailClient.send = async () => ({ Events: [event('akto-processor'), event('agent-session')] });
    const uses = await modules('nhiRuntime').secretUses(secretArn, async (_, load) => load());
    assert.equal(uses.length, 1);
});

test('tool Lambda roles keep only the secret reference from the environment', async () => {
    const toolRole = role + '-tool';
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => gatewaySend(command);
    config.lambdaClient.send = async () => ({ Role: toolRole, Environment: { Variables: { PASSWORD: 'PRIVATE', SECRET_ARN: secretArn } } });
    const message = await discover(modules);
    assert.equal(rowsOf(message).find(r => r.source === toolRole).metadata.secretArn, secretArn);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('knowledge base and runtime identities are linked to their agent', async () => {
    const { config, modules } = fixture();
    const kbRole = role + '-kb';
    const original = config.bedrockAgentClient.send;
    config.bedrockAgentClient.send = async command => {
        switch (command.constructor.name) {
            case 'ListAgentKnowledgeBasesCommand': return { agentKnowledgeBaseSummaries: [{ knowledgeBaseId: 'KB' }] };
            case 'GetKnowledgeBaseCommand': return { knowledgeBase: { knowledgeBaseArn: 'arn:aws:bedrock:us-east-1:1:knowledge-base/KB', roleArn: kbRole } };
            default: return original(command);
        }
    };
    assert.deepEqual(rowsOf(await discover(modules, 'AGENT')).map(r => r.source), [role, kbRole]);

    const workload = core + 'workload-identity-directory/default/workload-identity/demo';
    config.bedrockAgentCoreControlClient.send = async () => ({
        agentRuntimeArn: core + 'runtime/rt', agentRuntimeName: 'demo', roleArn: role,
        workloadIdentityDetails: { workloadIdentityArn: workload }
    });
    const rows = rowsOf(await discover(modules, 'RUNTIME'));
    assert.deepEqual(rows.map(r => r.identityType), ['IAM role', 'Workload identity']);
    assert.ok(rows.every(r => r.agentName === 'demo' && r.sourceType === 'AWS_AGENTCORE'));
});

test('denied permissions still deliver known references and schedule an early retry', async () => {
    const { config, handler, messages } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'ListHarnessesCommand': return { harnesses: [harness] };
            case 'GetHarnessCommand': return { harness };
            case 'ListAgentRuntimesCommand': return { agentRuntimes: [] };
            case 'ListTagsForResourceCommand': return { tags: {} };
            default: throw awsError('AccessDeniedException');
        }
    };
    assert.equal((await invoke(handler)).statusCode, 200);
    const data = messages.map(m => JSON.parse(m.requestPayload)).find(p => p.resourceType === 'HARNESS');
    assert.equal(data.nhiIdentities[0].source, role);
    assert.match(data.discoveryWarnings.join(), /Gateway/);
});

test('enrichment failure preserves the original discovery and schedules a retry', async () => {
    const { modules } = fixture();
    const entry = { resourceType: 'AGENT', resourceId: 'A', executionRoleArn: role };
    const message = { requestPayload: '{}', tag: '{}' };
    const nhi = modules('nhiDiscovery').createNhiEnrichment(() => 200000);
    await nhi.enrich(message, entry, agent, agent.agentArn, { get Owner() { throw Error('tag failure'); } });
    assert.deepEqual(message, { requestPayload: '{}', tag: '{}' });
    assert.equal(nhi.due(entry), false);
    assert.ok(entry.nhiRefreshAt <= Date.now() + 3600000);
});

test('standalone resources never receive NHI enrichment', async () => {
    const { modules } = fixture();
    const nhi = modules('nhiDiscovery').createNhiEnrichment(() => 200000);
    for (const resourceType of ['IAM_USER', 'SERVICE_AGENT', 'GATEWAY']) {
        const message = { requestPayload: '{}', tag: '{}' };
        await nhi.enrich(message, { resourceType }, {}, gatewayArn, {});
        assert.equal(message.requestPayload, '{}');
    }
});

test('a linked IAM user yields hashed access and Bedrock keys without the key ids', async () => {
    const { config, modules, state } = fixture();
    const principal = 'arn:aws:iam::1:user/client';
    state.tags = { 'akto:nhi-iam-user': principal };
    const original = config.iamClient.send;
    config.iamClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetUserCommand': return { User: { Arn: principal } };
            case 'ListAccessKeysCommand': return { AccessKeyMetadata: [{ AccessKeyId: 'AKIAPRIVATE0001', Status: 'Inactive' }] };
            case 'GetAccessKeyLastUsedCommand': return { AccessKeyLastUsed: { LastUsedDate: new Date('2026-02-01') } };
            case 'ListServiceSpecificCredentialsCommand': return { ServiceSpecificCredentials: [
                { ServiceSpecificCredentialId: 'ACCAPRIVATE0002', Status: 'Expired', ExpirationDate: new Date('2026-01-01') }] };
            default: return original(command);
        }
    };
    const message = await discover(modules, 'AGENT');
    const keys = rowsOf(message).filter(r => r.metadata.principal);
    assert.deepEqual(keys.map(r => [r.identityType, r.identityName]), [['IAM access key', 'Key ID …0001'], ['Bedrock API key', 'Key ID …0002']]);
    assert.equal(keys[0].metadata.credentialStatus, 'Inactive');
    assert.equal(keys[0].expiryDate, 0);
    assert.equal(keys[1].expiryDate, Date.parse('2026-01-01') / 1000);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('runtime discovery adds only the latest session and workload token times', async () => {
    const { config, modules } = fixture();
    const workload = core + 'workload-identity-directory/default/workload-identity/demo';
    const event = (eventSource, eventName, eventTime, extra) => ({ CloudTrailEvent: JSON.stringify(
        { eventSource, eventName, eventTime, awsRegion: 'us-east-1', recipientAccountId: '1', ...extra }) });
    const session = time => event('sts.amazonaws.com', 'AssumeRole', time, { requestParameters: { roleArn: role },
        responseElements: { credentials: { expiration: 'Jan 2, 2026, 1:00:00 PM', sessionToken: 'PRIVATE' } } });
    config.trailClient.send = async ({ input }) => input.LookupAttributes[0].AttributeKey === 'ResourceName'
        ? { Events: [session('2026-01-01T00:00:00Z'), session('2026-01-02T00:00:00Z')] }
        : { Events: [event('bedrock-agentcore.amazonaws.com', input.LookupAttributes[0].AttributeValue,
            '2026-01-03T00:00:00Z', { requestParameters: { workloadName: 'demo', userId: 'PRIVATE' } })] };
    config.bedrockAgentCoreControlClient.send = async () => ({
        agentRuntimeArn: core + 'runtime/rt', roleArn: role, workloadIdentityDetails: { workloadIdentityArn: workload }
    });
    const message = await discover(modules, 'RUNTIME');
    const [roleRow, workloadRow] = rowsOf(message);
    assert.equal(roleRow.metadata.lastIssuedAt, '2026-01-02T00:00:00Z');
    assert.ok(roleRow.metadata.sessionExpiry.startsWith('2026-01-02'));
    assert.equal(roleRow.expiryDate, 0);
    assert.equal(workloadRow.metadata.lastIssuedAt, '2026-01-03T00:00:00Z');
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('gateway identities carry the gateway and tool they belong to, and the tool secret gets its own row', async () => {
    const toolRole = role + '-tool';
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => command.constructor.name === 'GetGatewayCommand'
        ? { ...gatewaySend(command), name: 'lab-gateway', roleArn: role + '-gateway' } : gatewaySend(command);
    config.lambdaClient.send = async () => ({ Role: toolRole, Environment: { Variables: { SECRET_ARN: secretArn } } });
    const rows = rowsOf(await discover(modules));
    const gatewayRole = rows.find(r => r.source === role + '-gateway');
    assert.equal(gatewayRole.metadata.gateway, 'lab-gateway');
    assert.equal(gatewayRole.metadata.target, undefined);
    const tool = rows.find(r => r.source === toolRole);
    assert.deepEqual([tool.metadata.gateway, tool.metadata.target], ['lab-gateway', 'maps']);
});

test('header, environment and knowledge base secrets are reported by reference', async () => {
    const oauth = core + 'token-vault/default/oauth2credentialprovider/notes';
    const secret = name => 'arn:aws:secretsmanager:us-east-1:1:secret:' + name + '-abc123';
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetHarnessCommand': return { harness: { ...harness,
                environmentVariables: { DB: secret('db'), PASSWORD: 'PRIVATE' },
                allowedTools: ['@notes'],
                tools: [{ name: 'notes', config: { remoteMcp: { url: 'https://mcp.notes.example/PRIVATE',
                    headers: { authorization: 'Bearer ${' + oauth + '}', other: 'PRIVATE' } } } }] } };
            case 'GetOauth2CredentialProviderCommand': return { oauth2ProviderConfigOutput: { customOauth2ProviderConfig: { clientId: 'client-1' } } };
            default: return {};
        }
    };
    const message = await discover(modules);
    const byName = Object.fromEntries(rowsOf(message).map(r => [r.identityName, r]));
    assert.equal(byName.db.identityType, 'Stored secret');
    assert.equal(byName.notes.identityType, 'OAuth provider');
    assert.equal(byName.notes.metadata.clientId, 'client-1');
    assert.equal(byName.notes.mcpServerHost, 'mcp.notes.example');
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);

    const original = config.bedrockAgentClient.send;
    config.bedrockAgentClient.send = async command => {
        switch (command.constructor.name) {
            case 'ListAgentKnowledgeBasesCommand': return { agentKnowledgeBaseSummaries: [{ knowledgeBaseId: 'KB' }] };
            case 'GetKnowledgeBaseCommand': return { knowledgeBase: { name: 'handbook', roleArn: role + '-kb',
                knowledgeBaseArn: 'arn:aws:bedrock:us-east-1:1:knowledge-base/KB',
                storageConfiguration: { type: 'PINECONE', pineconeConfiguration: { credentialsSecretArn: secret('pinecone') } } } };
            case 'ListDataSourcesCommand': return { dataSourceSummaries: [{ dataSourceId: 'S' }] };
            case 'GetDataSourceCommand': return { dataSource: { dataSourceConfiguration: { type: 'CONFLUENCE',
                confluenceConfiguration: { sourceConfiguration: { credentialsSecretArn: secret('confluence') } } } } };
            default: return original(command);
        }
    };
    const rows = rowsOf(await discover(modules, 'AGENT'));
    assert.deepEqual(rows.filter(r => r.identityType === 'Stored secret').map(r => r.identityName), ['pinecone', 'confluence']);
    assert.ok(rows.filter(r => r.metadata.target).every(r => r.metadata.target === 'handbook'));
});

test('a tool the harness cannot call contributes no credential, in every allowedTools form', async () => {
    for (const [allowedTools, expected] of [[['@lab/maps___lookup'], true], [['@lab/*'], true], [['@lab'], true],
        [['@l*/maps___*'], true], [['@*/ma*'], true], [['*'], true], [['@lab/other___lookup'], false], [['shell'], false], [[], false]]) {
        const { config, modules } = fixture();
        config.bedrockAgentCoreControlClient.send = async command => command.constructor.name === 'GetHarnessCommand'
            ? { harness: { ...harness, allowedTools } } : gatewaySend(command);
        assert.equal(rowsOf(await discover(modules)).some(r => r.metadata.target === 'maps'), expected, allowedTools.join());
    }
});

test('a disabled knowledge base association is not reported', async () => {
    const { config, modules } = fixture();
    const original = config.bedrockAgentClient.send;
    config.bedrockAgentClient.send = async command => command.constructor.name === 'ListAgentKnowledgeBasesCommand'
        ? { agentKnowledgeBaseSummaries: [{ knowledgeBaseId: 'KB', knowledgeBaseState: 'DISABLED' }] } : original(command);
    assert.ok(rowsOf(await discover(modules, 'AGENT')).every(r => !r.metadata.target));
});

test('runtime events show which role used a tool credential without ids or tokens', async () => {
    const { config, modules } = fixture();
    const gatewayRole = role + '-gateway';
    config.bedrockAgentCoreControlClient.send = async command => command.constructor.name === 'GetGatewayCommand'
        ? { ...gatewaySend(command), protocolType: 'MCP', roleArn: gatewayRole } : gatewaySend(command);
    const event = (eventName, eventTime, requestParameters, extra) => ({ CloudTrailEvent: JSON.stringify({
        eventName, eventTime, requestParameters, awsRegion: 'us-east-1', recipientAccountId: '1',
        userIdentity: { accessKeyId: 'ASIAPRIVATE000009WXY', sessionContext: { sessionIssuer: { arn: gatewayRole } } }, ...extra }) });
    const lookups = [];
    config.trailClient.send = async ({ input }) => {
        const [{ AttributeKey, AttributeValue }] = input.LookupAttributes;
        lookups.push(AttributeValue);
        if (AttributeValue === 'GetResourceApiKey') {
            return { Events: [event('GetResourceApiKey', '2026-01-03T00:00:00Z',
                { resourceCredentialProviderName: 'linear', workloadIdentityToken: 'PRIVATE' })] };
        }
        if (AttributeKey === 'ResourceName' && AttributeValue === secretArn) {
            return { Events: [event('GetSecretValue', '2026-01-04T00:00:00Z', { secretId: secretArn }, { errorCode: 'AccessDenied' })] };
        }
        return { Events: [] };
    };
    const message = await discover(modules);
    const rows = rowsOf(message);
    const key = rows.find(r => r.source === provider);
    assert.deepEqual(key.metadata.activity.map(a => [a.event, a.role, a.status, a.session]),
        [['GetSecretValue', 'test-gateway', 'Failed', '9WXY'], ['GetResourceApiKey', 'test-gateway', 'Succeeded', '9WXY']]);
    assert.equal(rows.find(r => r.source === gatewayRole).metadata.activity.length, 2);
    assert.equal(lookups.filter(v => v === secretArn).length, 1);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE|ASIA/);
});

test('only tool credentials that are secrets count as MCP server identities', async () => {
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => gatewaySend(command);
    config.lambdaClient.send = async () => ({ Role: role + '-tool', Environment: { Variables: { SECRET_ARN: secretArn } } });
    const rows = rowsOf(await discover(modules));
    assert.deepEqual(rows.filter(r => r.usedFor === 'MCP_SERVER').map(r => r.identityType).sort(), ['API key', 'Stored secret']);
    assert.ok(rows.filter(r => r.identityType === 'IAM role').every(r => r.usedFor === 'AI_AGENT' && !r.mcpServerHost));
});

test('a credential is reported removed only after two complete passes without it', async () => {
    const { config, modules } = fixture();
    const nhi = modules('nhiDiscovery').createNhiEnrichment(() => 200000);
    const entry = { resourceType: 'HARNESS', resourceId: 'H', resourceName: 'weather', executionRoleArn: role };
    let tools = harness.tools;
    let denied = false;
    config.bedrockAgentCoreControlClient.send = async command => {
        if (denied && command.constructor.name === 'ListGatewayTargetsCommand') throw awsError('AccessDeniedException');
        return gatewaySend(command);
    };
    async function pass() {
        const message = { requestPayload: '{}', tag: '{}' };
        await nhi.enrich(message, entry, { ...harness, tools }, harness.arn, {});
        return rowsOf(message).filter(r => r.metadata.credentialStatus === 'Removed').map(r => r.identityName);
    }
    assert.deepEqual(await pass(), []);
    denied = true;
    assert.deepEqual(await pass(), []);
    assert.deepEqual(await pass(), []);
    denied = false;
    tools = [];
    assert.deepEqual(await pass(), []);
    assert.deepEqual(await pass(), ['linear']);
});
