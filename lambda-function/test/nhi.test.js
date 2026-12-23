const assert = require('node:assert/strict');
const { test } = require('node:test');
const { load, invoke, awsError } = require('./harness');

const role = 'arn:aws:iam::1:role/test';
const core = 'arn:aws:bedrock-agentcore:us-east-1:1:';
const gatewayArn = core + 'gateway/demo';
const agent = { agentId: 'A', agentName: 'orion', agentArn: 'arn:aws:bedrock:us-east-1:1:agent/A',
    agentResourceRoleArn: role, instruction: 'PRIVATE' };
const gateway = { name: 'lab', config: { agentCoreGateway: { gatewayArn } } };
const harness = { harnessId: 'H', harnessName: 'weather', arn: core + 'harness/H', executionRoleArn: role,
    tools: [gateway], allowedTools: ['@lab/maps___lookup'], systemPrompt: 'PRIVATE' };

function fixture(env = {}) {
    const state = { agents: [agent], agentMetadata: agent };
    const app = load(state, env);
    const messages = [];
    global.fetch = async (_, opts) => {
        messages.push(...JSON.parse(opts.body).batchData.filter(m => JSON.parse(m.tag)['discovery-type'] === 'NHI_METADATA'));
        return { ok: true, json: async () => ({}) };
    };
    return { ...app, state, messages };
}

test('old stacks skip the refresh entirely', async () => {
    const { handler, state, messages } = fixture();
    assert.equal((await invoke(handler)).statusCode, 200);
    assert.equal(state.nhiMarker, undefined);
    assert.equal(messages.length, 0);
});

test('main handler checkpoints separately and refreshes known agents', async () => {
    const { handler, state, messages } = fixture({ ENABLE_NHI_DISCOVERY: 'true' });
    assert.equal(JSON.parse((await invoke(handler)).body).nhi.sent, 1);
    assert.equal(JSON.parse((await invoke(handler)).body).nhi.sent, 0);
    state.nhiMarker = '{}';
    assert.equal(JSON.parse((await invoke(handler)).body).nhi.sent, 1);
    assert.equal(messages.length, 2);
    assert.equal(messages[0].publishToGuardrails, false);
    assert.equal(JSON.parse(messages[0].requestPayload).nhiIdentities[0].source, role);
    assert.doesNotMatch(JSON.stringify(messages), /PRIVATE/);
});

test('permission failures preserve harness, allowed tools and provider evidence', async () => {
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetHarnessCommand': return { harness };
            case 'GetGatewayCommand': return { gatewayArn, roleArn: role };
            case 'ListGatewayTargetsCommand': return { items: [{ targetId: 't' }] };
            case 'GetGatewayTargetCommand': return {
                name: 'maps', targetConfiguration: { mcp: { openApiSchema: {
                    inlinePayload: JSON.stringify({ paths: { '/': { get: { operationId: 'lookup', description: 'PRIVATE' } } } })
                } } },
                credentialProviderConfigurations: [{ credentialProviderType: 'OAUTH', credentialProvider: {
                    oauthCredentialProvider: { providerArn: core + 'token-vault/default/oauth2credentialprovider/maps', scopes: ['read'] }
                } }]
            };
            case 'GetOauth2CredentialProviderCommand': throw awsError('AccessDeniedException');
            default: return {};
        }
    };
    const message = await modules('nhiDiscovery').collect({ type: 'HARNESS', id: 'H' }, () => 200000);
    const payload = JSON.parse(message.requestPayload);
    assert.equal(payload.nhiIdentities.length, 3);
    assert.equal(payload.nhiIdentities[2].metadata.scope, 'read');
    assert.equal(payload.gatewayTargets[0].tools, 'GET lookup');
    assert.equal(payload.gatewayTargets[0].selectors, '@lab/maps___lookup');
    assert.match(payload.discoveryWarnings.join(), /AccessDenied/);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('standalone runtimes expose their execution role', async () => {
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async () => ({
        agentRuntimeArn: core + 'runtime/rt', agentRuntimeName: 'demo', roleArn: role
    });
    const message = await modules('nhiDiscovery').collect({ type: 'RUNTIME', id: 'rt' }, () => 200000);
    const [row] = JSON.parse(message.requestPayload).nhiIdentities;
    assert.equal(row.agentType, 'AGENTCORE_RUNTIME');
    assert.equal(row.source, role);
});

test('all additional permissions denied still delivers known references through the handler', async () => {
    const { config, handler, messages } = fixture({ ENABLE_NHI_DISCOVERY: 'true' });
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'ListHarnessesCommand': return { harnesses: [harness] };
            case 'GetHarnessCommand': return { harness };
            case 'ListAgentRuntimesCommand': return { agentRuntimes: [] };
            case 'ListTagsForResourceCommand': return { tags: {} };
            default: throw awsError('AccessDeniedException');
        }
    };
    const response = await invoke(handler);
    assert.equal(response.statusCode, 200);
    assert.equal(JSON.parse(response.body).nhi.partial, 1);
    assert.equal(messages.length, 2);
    const data = messages.map(m => JSON.parse(m.requestPayload)).find(p => p.resourceType === 'HARNESS');
    assert.equal(data.gateways[0].gatewayArn, gatewayArn);
    assert.deepEqual(data.gateways[0].selectors, harness.allowedTools);
    assert.equal(data.nhiIdentities[0].source, role);
    assert.match(data.discoveryWarnings.join(), /Gateway/);
});

test('independent target reads preserve summaries and omit Lambda environment access', async () => {
    const { config, modules } = fixture();
    let calls = 0;
    config.lambdaClient.send = async () => { calls++; };
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetHarnessCommand': return { harness };
            case 'GetGatewayCommand': throw awsError('AccessDeniedException');
            case 'ListGatewayTargetsCommand':
                if (command.input.nextToken) throw awsError('AccessDeniedException');
                return { items: [{ targetId: 'a', name: 'maps' }, { targetId: 'b' }], nextToken: 'page2' };
            case 'GetGatewayTargetCommand':
                if (command.input.targetId === 'a') throw awsError('AccessDeniedException');
                return { name: 'notion', targetConfiguration: { mcp: { lambda: {
                    lambdaArn: 'arn:aws:lambda:us-east-1:1:function:bridge',
                    toolSchema: { inlinePayload: [{ name: 'checkPage' }] }
                } } } };
            default: return {};
        }
    };
    const data = JSON.parse((await modules('nhiDiscovery').collect({ type: 'HARNESS', id: 'H' }, () => 200000)).requestPayload);
    assert.match(data.discoveryWarnings.join(), /Gateway targets: AccessDenied/);
    assert.equal(data.gatewayTargets[0].target, 'maps');
    assert.equal(data.gatewayTargets[0].authentication, 'Unknown');
    assert.equal(data.gatewayTargets[1].tools, 'checkPage');
    assert.match(data.gatewayTargets[1].functionArn, /bridge$/);
    assert.equal(calls, 0);
});

test('remote MCP, static MCP tools and connectors expose only selected fields', async () => {
    const { config, modules } = fixture();
    const url = 'https://user:PRIVATE@mcp.notion.com/PRIVATE?token=PRIVATE';
    const remote = { name: 'notion', config: { remoteMcp: { url, headers: { authorization: 'PRIVATE' } } } };
    const targets = [
        { mcpServer: { endpoint: url, mcpToolSchema: { inlinePayload: [{ name: 'search', description: 'PRIVATE' }] } } },
        { connector: { source: { connectorId: 'docs' }, enabled: ['list'], configurations: [{ parameterValues: { key: 'PRIVATE' } }] } }
    ];
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetHarnessCommand': return { harness: { ...harness, tools: [gateway, remote] } };
            case 'GetGatewayCommand': return { gatewayArn, roleArn: role };
            case 'ListGatewayTargetsCommand': return { items: [{ targetId: '0' }, { targetId: '1' }] };
            case 'GetGatewayTargetCommand': return { name: 'docs', targetConfiguration: { mcp: targets[command.input.targetId] } };
            default: return {};
        }
    };
    const message = await modules('nhiDiscovery').collect({ type: 'HARNESS', id: 'H' }, () => 200000);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
    const data = JSON.parse(message.requestPayload);
    assert.equal(data.remoteMcpServers[0].host, 'mcp.notion.com');
    assert.equal(data.gatewayTargets[0].mcpHost, 'mcp.notion.com');
    assert.equal(data.gatewayTargets[0].tools, 'search');
    assert.equal(data.gatewayTargets[1].connectorId, 'docs');
    assert.equal(data.gatewayTargets[1].tools, 'list');
});

test('a denied detail read still delivers the listed agent and marks incomplete coverage', async () => {
    const { config, handler, messages } = fixture({ ENABLE_NHI_DISCOVERY: 'true' });
    config.bedrockAgentClient.send = async command => {
        if (command.constructor.name === 'ListAgentsCommand') return { agentSummaries: [agent] };
        throw awsError('AccessDeniedException');
    };
    const response = await invoke(handler);
    assert.equal(response.statusCode, 200);
    const data = JSON.parse(messages[0].requestPayload);
    assert.equal(data.resourceName, agent.agentName);
    assert.equal(data.nhiIdentities.length, 0);
    assert.match(data.discoveryWarnings.join(), /Resource details/);
});

test('denied NHI marker read permits delivery without overwriting unknown state', async () => {
    const { config, handler, messages, state } = fixture({ ENABLE_NHI_DISCOVERY: 'true' });
    const send = config.s3Client.send.bind(config.s3Client);
    config.s3Client.send = async command => {
        if (command.input.Key?.includes('/nhi/') && command.constructor.name === 'GetObjectCommand') throw awsError('AccessDenied');
        return send(command);
    };
    const result = JSON.parse((await invoke(handler)).body);
    assert.equal(result.nhi.markerReadError, 'AccessDenied');
    assert.equal(messages.length, 1);
    assert.equal(state.nhiMarker, undefined);
});
