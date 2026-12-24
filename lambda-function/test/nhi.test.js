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
    const app = load(state, { ENABLE_NHI_DISCOVERY: 'true', ...env });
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
        if (command.constructor.name === 'ListAgentRuntimesCommand') return { agentRuntimes: type === 'RUNTIME' ? [{agentRuntimeId: 'rt', agentRuntimeName: 'demo'}] : [] };
        return send(command);
    };
    return (await modules('traceDiscovery').discoverNewResources({}, remaining, nhi))[0];
}

test('old stacks retain ordinary discovery without extra calls', async () => {
    const { handler, state, messages } = fixture({ ENABLE_NHI_DISCOVERY: '' });
    assert.equal((await invoke(handler)).statusCode, 200);
    assert.equal(messages.length, 1);
    assert.equal(JSON.parse(messages[0].requestPayload).nhiIdentities, undefined);
    assert.equal(state.awsCalls.ListAgentActionGroupsCommand, undefined);
});

test('one discovery record refreshes in the original manifest with no separate inventory', async () => {
    const { handler, state, messages } = fixture();
    await invoke(handler);
    await invoke(handler);
    assert.equal(messages.length, 1);
    const manifest = JSON.parse(state.manifest);
    assert.ok(manifest.discoveredAgents['agent-A'].nhiRefreshAt);
    manifest.discoveredAgents['agent-A'].nhiRefreshAt = 1;
    state.manifest = JSON.stringify(manifest);
    await invoke(handler);
    assert.equal(messages.length, 2);
    assert.equal(messages[0].publishToGuardrails, false);
    assert.equal(JSON.parse(messages[0].tag)['discovery-type'], 'METADATA_ONLY');
    assert.equal(JSON.parse(messages[0].requestPayload).nhiIdentities[0].source, role);
    assert.doesNotMatch(JSON.stringify(messages), /PRIVATE/);
});

test('creator tag, history and owner remain independent', async () => {
    const { config, state, modules } = fixture({ NHI_CREATOR_HISTORY: 'true' });
    state.tags = { CreatedBy: 'alice@example.com', Owner: 'Ops' };
    config.trailClient.send = async () => ({ Events: [
        { EventName: 'CreateAgentAlias', Resources: [{ ResourceName: agent.agentArn }], Username: 'wrong' },
        { EventName: 'CreateAgent', Resources: [{ ResourceName: agent.agentArn }], Username: 'deployer', CloudTrailEvent: 'PRIVATE' }
    ] });
    const msg = await discover(modules, 'AGENT');
    const tags = JSON.parse(msg.tag);
    assert.equal(tags['bedrock-created-by'], 'alice@example.com');
    assert.equal(tags['bedrock-owner'], 'Ops');
    assert.equal(tags['bedrock-cloudtrail-creator'], 'deployer');
    assert.doesNotMatch(JSON.stringify(msg), /PRIVATE/);
});

test('permission failures preserve harness, allowed tools and provider evidence', async () => {
    const { config, modules } = fixture();
    config.bedrockAgentCoreControlClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetHarnessCommand': return { harness };
            case 'GetGatewayCommand': return { gatewayArn, roleArn: role, protocolType: 'MCP', gatewayUrl: 'https://demo.example/mcp' };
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
    const message = await discover(modules, 'HARNESS');
    const payload = JSON.parse(message.requestPayload);
    assert.equal(payload.nhiIdentities.length, 2);
    assert.equal(payload.nhiIdentities[0].metadata.bindings.length, 2);
    assert.equal(payload.nhiIdentities[1].usedFor, 'MCP_SERVER');
    assert.equal(payload.nhiIdentities[1].mcpServerHost, 'demo.example');
    assert.equal(payload.nhiIdentities[1].metadata.scope, 'read');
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
    const message = await discover(modules, 'RUNTIME');
    const [row] = JSON.parse(message.requestPayload).nhiIdentities;
    assert.equal(JSON.parse(message.tag).agentType, 'AGENTCORE_RUNTIME');
    assert.equal(row.agentName, undefined);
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
    assert.equal(messages.length, 2);
    const data = messages.map(m => JSON.parse(m.requestPayload)).find(p => p.resourceType === 'HARNESS');
    assert.equal(data.gateways[0].gatewayArn, gatewayArn);
    assert.deepEqual(data.gateways[0].selectors, harness.allowedTools);
    assert.equal(data.nhiIdentities[0].source, role);
    assert.match(data.discoveryWarnings.join(), /Gateway/);
});

test('independent target reads preserve summaries and omit Lambda environment access', async () => {
    const { config, modules } = fixture();
    const calls = [];
    config.lambdaClient.send = async command => {
        calls.push(command.constructor.name);
        return {};
    };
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
    const data = JSON.parse((await discover(modules, 'HARNESS')).requestPayload);
    assert.match(data.discoveryWarnings.join(), /Gateway targets: AccessDenied/);
    assert.equal(data.gatewayTargets[0].target, 'maps');
    assert.equal(data.gatewayTargets[0].authentication, 'Unknown');
    assert.equal(data.gatewayTargets[1].tools, 'checkPage');
    assert.match(data.gatewayTargets[1].functionArn, /bridge$/);
    assert.deepEqual(calls, ['ListTagsCommand', 'GetPolicyCommand']);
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
    const message = await discover(modules, 'HARNESS');
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
    const data = JSON.parse(message.requestPayload);
    assert.equal(data.remoteMcpServers[0].host, 'mcp.notion.com');
    assert.equal(data.gatewayTargets[0].mcpHost, 'mcp.notion.com');
    assert.equal(data.gatewayTargets[0].tools, 'search');
    assert.equal(data.gatewayTargets[1].connectorId, 'docs');
    assert.equal(data.gatewayTargets[1].tools, 'list');
});

test('a credential declaration is independent of authentication and provider', async () => {
    const { modules, config } = fixture({ NHI_SECRET_PREFIX: 'integrations/' });
    const provider = core + 'token-vault/default/apikeycredentialprovider/linear';
    const arn = 'arn:aws:secretsmanager:us-east-1:1:secret:integrations/linear-123456';
    config.bedrockAgentCoreControlClient.send = async command => {
        if (command.constructor.name === 'GetHarnessCommand') return { harness };
        if (command.constructor.name === 'GetGatewayCommand') return { gatewayArn };
        if (command.constructor.name === 'ListGatewayTargetsCommand') return { items: [{ targetId: 't' }] };
        if (command.constructor.name === 'GetGatewayTargetCommand') return { credentialProviderConfigurations: [
            { credentialProvider: { apiKeyCredentialProvider: { providerArn: provider } } }
        ] };
        if (command.constructor.name === 'GetApiKeyCredentialProviderCommand') return {
            apiKeySecretArn: { secretArn: arn }, apiKeySecretSource: 'EXTERNAL'
        };
        return { tags: { Team: 'Platform' } };
    };
    const calls = [];
    config.secretsClient.send = async command => {
        calls.push(command.constructor.name);
        if (command.constructor.name === 'DescribeSecretCommand') return {
            Tags: [{ Key: 'CredentialType', Value: 'LinearPersonalToken' }, { Key: 'ApplicationOwner', Value: 'Apps' },
                { Key: 'Other', Value: 'PRIVATE' }], NextRotationDate: new Date(10000)
        };
        if (command.constructor.name === 'ListSecretVersionIdsCommand') {
            return command.input.NextToken ? { Versions: [{ VersionStages: ['AWSCURRENT'] }] } :
                { Versions: [{ VersionStages: ['AWSPREVIOUS'] }], NextToken: 'x' };
        }
        return { ResourcePolicy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { AWS: role },
            Action: 'secretsmanager:GetSecretValue', Condition: { StringEquals: { 'aws:PrincipalTag/team': 'PRIVATE' } } }] }) };
    };
    const message = await discover(modules);
    const m = JSON.parse(message.requestPayload).nhiIdentities.find(r => r.source === provider).metadata;
    assert.equal(m.credentialType, 'API_KEY');
    assert.equal(m.declaredCredentialType, 'LinearPersonalToken');
    assert.equal(m.secretOwner, 'Apps');
    assert.equal(m.owner, 'Platform');
    assert.equal(m.versionCount, 2);
    assert.equal(m.declaredExpiry, undefined);
    assert.deepEqual(m.secretPolicy[0].principals, [role]);
    assert.deepEqual(calls, ['DescribeSecretCommand', 'GetResourcePolicyCommand', 'ListSecretVersionIdsCommand', 'ListSecretVersionIdsCommand']);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('role policy links distinguish potential secret access, owner, deny and excluded actions', async () => {
    const { config, modules } = fixture();
    const policy = 'arn:aws:iam::1:policy/integration';
    const secret = 'arn:aws:secretsmanager:us-east-1:1:secret:external-abcdef';
    config.iamClient.send = async command => {
        switch (command.constructor.name) {
            case 'GetRoleCommand': return { Role: { Tags: [{ Key: 'Owner', Value: 'Ops' }] } };
            case 'ListAttachedRolePoliciesCommand': return command.input.Marker ?
                { AttachedPolicies: [{ PolicyName: 'integration', PolicyArn: policy }] } : { IsTruncated: true, Marker: 'next' };
            case 'GetPolicyCommand': return { Policy: { DefaultVersionId: 'v1' } };
            case 'GetPolicyVersionCommand': return { PolicyVersion: { Document: { Statement: [
                { Effect: 'Allow', Action: 'secretsmanager:GetSecretValue', Resource: secret },
                { Effect: 'Deny', Action: 'secretsmanager:*', Resource: secret + '2' },
                { Effect: 'Allow', NotAction: 'secretsmanager:GetSecretValue', Resource: secret + '3' }
            ] } } };
            case 'ListPolicyTagsCommand': return { Tags: [{ Key: 'Team', Value: 'Security' }] };
            default: return {};
        }
    };
    const m = await discover(modules, 'AGENT');
    const row = JSON.parse(m.requestPayload).nhiIdentities[0];
    assert.deepEqual(row.owner, { name: 'Ops' });
    assert.equal(row.metadata.policyOwners[0].owner, 'Security');
    assert.deepEqual(row.metadata.policySecretReferences.map(x => x.secretArn), [secret]);
    assert.equal(row.metadata.identityStatements[1].effect, 'Deny');
});

test('CloudTrail denial preserves tagged ownership and action groups without copying function configuration', async () => {
    const { config, modules, state } = fixture({ NHI_CREATOR_HISTORY: 'true' });
    state.tags = { OwnerEmail: 'team@example.com' };
    config.trailClient.send = async () => { throw awsError('AccessDeniedException'); };
    const send = config.bedrockAgentClient.send;
    config.bedrockAgentClient.send = async command => {
        if (command.constructor.name === 'ListAgentActionGroupsCommand') {
            assert.equal(command.input.agentVersion, 'DRAFT');
            return { actionGroupSummaries: [{ actionGroupId: 'G' }] };
        }
        if (command.constructor.name === 'GetAgentActionGroupCommand') return {
            agentActionGroup: { actionGroupName: 'weather', actionGroupExecutor: { lambda: 'arn:aws:lambda:us-east-1:1:function:weather' },
                apiSchema: { payload: 'PRIVATE' } }
        };
        return send(command);
    };
    const message = await discover(modules, 'AGENT');
    const payload = JSON.parse(message.requestPayload);
    assert.equal(payload.actionGroups[0].executor, 'Lambda');
    assert.equal(payload.ownership.owner, 'team@example.com');
    assert.equal(payload.creator, undefined);
    assert.match(payload.discoveryWarnings.join(), /Creator history: AccessDenied/);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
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

test('MCP gateway discovery includes standalone identities and avoids duplicating harness credentials', async () => {
    const { config, modules } = fixture();
    const remaining = () => 200000;
    const entries = {};
    const discoverAll = () => modules('traceDiscovery').discoverNewResources(entries, remaining, modules('nhiDiscovery').createNhiEnrichment(remaining));
    config.bedrockAgentCoreControlClient.send = async command => {
        const id = command.input.gatewayIdentifier;
        switch (command.constructor.name) {
            case 'ListHarnessesCommand': return { harnesses: [harness] };
            case 'GetHarnessCommand': return { harness };
            case 'ListGatewaysCommand': return { items: [{ gatewayId: 'demo' }, { gatewayId: 'standalone' }, {gatewayId: 'http'}] };
            case 'GetGatewayCommand': return { gatewayId: id, gatewayArn: core + 'gateway/' + id, name: id,
                protocolType: id === 'http' ? undefined : 'MCP', gatewayUrl: 'https://' + id + '.example/mcp', roleArn: role };
            default: return {};
        }
    };
    const records = await discoverAll();
    assert.equal(records.length, 4);
    assert.equal(JSON.parse(records[3].tag)['mcp-server'], undefined);
    assert.equal(JSON.parse(records[3].requestPayload).nhiIdentities[0].usedFor, 'AI_AGENT');
    assert.equal(JSON.parse(records[1].tag)['mcp-server'], 'MCP Server');
    assert.equal(JSON.parse(records[1].requestPayload).nhiIdentities, undefined);
    const independent = JSON.parse(records[2].requestPayload);
    assert.equal(independent.nhiIdentities.length, 1);
    assert.equal(independent.nhiIdentities[0].mcpServerHost, 'standalone.example');
    assert.equal((await discoverAll()).length, 0);
});

test('ALL inspects current linked secrets in the local account and region only', async () => {
    const { modules, config } = fixture({ NHI_EXPIRY_SECRET_ARNS: 'ALL' });
    const inspect = modules('nhiMetadata').inspectExpiry;
    const run = (_, f) => f();
    const arn = 'arn:aws:secretsmanager:us-east-1:1:secret:external-123456';
    const reads = [];
    config.secretsClient.send = async command => {
        reads.push(command.input);
        return { SecretString: JSON.stringify({ apiKey: 'PRIVATE', expires_at: 1890000000 }) };
    };
    assert.deepEqual(await inspect(undefined, run), {});
    assert.deepEqual(await inspect(arn.replace(':1:', ':2:'), run), {});
    assert.deepEqual(await inspect(arn.replace('us-east-1', 'us-west-2'), run), {});
    assert.deepEqual(await inspect(arn, run), { accessTokenExpiresAt: 1890000000, expirySource: 'Secret expires_at' });
    assert.deepEqual(reads, [{ SecretId: arn, VersionStage: 'AWSCURRENT' }]);
});

test('only explicitly allowed provider secrets yield an expiry and never expose token material', async () => {
    const arn = 'arn:aws:secretsmanager:us-east-1:1:secret:demo-123456';
    const { modules, config } = fixture({ NHI_EXPIRY_SECRET_ARNS: arn });
    const inspect = modules('nhiMetadata').inspectExpiry;
    const run = (_, f) => f();
    const encoded = data => Buffer.from(JSON.stringify(data)).toString('base64url');
    const jwt = [encoded({ alg: 'RS256' }), encoded({ exp: 1800000000, sub: 'PRIVATE' }), 'signature'].join('.');
    let value = jwt;
    let reads = 0;
    config.secretsClient.send = async command => {
        reads++;
        assert.equal(command.constructor.name, 'GetSecretValueCommand');
        assert.deepEqual(command.input, { SecretId: arn, VersionStage: 'AWSCURRENT' });
        return { SecretString: value };
    };
    assert.deepEqual(await inspect(arn + 'x', run), {});
    assert.equal(reads, 0);
    for (const input of [jwt, JSON.stringify({ apiKey: jwt }), JSON.stringify({ access_token: jwt })]) {
        value = input;
        assert.deepEqual(await inspect(arn, run), { accessTokenExpiresAt: 1800000000, expirySource: 'JWT exp (unverified)' });
    }
    value = JSON.stringify({ expires_at: 1890000000, access_token: 'PRIVATE' });
    assert.deepEqual(await inspect(arn, run), { accessTokenExpiresAt: 1890000000, expirySource: 'Secret expires_at' });
    for (const input of ['opaque', '{broken', 'a.b.c', '{"expires_at": "PRIVATE"}', undefined]) {
        value = input;
        assert.deepEqual(await inspect(arn, run), { expirySource: 'No embedded expiry' });
    }
});

test('Bedrock IAM inventory pages, masks identifiers, preserves expiry and separates general AWS keys', async () => {
    const { modules, config } = fixture();
    const arn = 'arn:aws:iam::1:user/team/demo';
    const key = { UserName: 'demo', ServiceName: 'bedrock.amazonaws.com', Status: 'Expired',
        ServiceSpecificCredentialId: 'PRIVATE1234', ExpirationDate: new Date('2026-01-01T00:00:00Z') };
    config.iamClient.send = async command => {
        switch (command.constructor.name) {
            case 'ListServiceSpecificCredentialsCommand':
                assert.equal(command.input.AllUsers, true);
                assert.equal(command.input.ServiceName, key.ServiceName);
                return command.input.Marker ? { ServiceSpecificCredentials: [key] } :
                    { IsTruncated: true, Marker: 'next', ServiceSpecificCredentials: [{ ...key, ServiceName: 'other' }] };
            case 'GetUserCommand': return { User: { Arn: arn, UserName: 'demo', UserId: 'id', Tags: [{Key:'Team',Value:'Apps'}] } };
            case 'ListAccessKeysCommand': return { AccessKeyMetadata: [{ UserName: 'demo', Status: 'Active', AccessKeyId: 'PRIVATE2234' }] };
            case 'GetAccessKeyLastUsedCommand': return { AccessKeyLastUsed: { ServiceName: 's3' } };
            default: throw Error('Unexpected IAM call');
        }
    };
    const messages = [], entries = {};
    const nhi = modules('nhiDiscovery').createNhiEnrichment(() => 200000);
    await nhi.discoverUsers(entries, messages);
    await nhi.discoverUsers(entries, messages);
    assert.equal(messages.length, 1);
    assert.doesNotMatch(JSON.stringify(messages), /PRIVATE/);
    assert.equal(JSON.parse(messages[0].tag)['bedrock-identity-arn'], arn);
    const data = JSON.parse(messages[0].requestPayload);
    assert.equal(data.resourceType, 'IAM_USER');
    assert.equal(data.executionRoleArn, undefined);
    assert.equal(data.ownership.owner, 'Apps');
    assert.deepEqual(data.nhiIdentities.map(i => i.identityType), ['IAM user','Bedrock API key','IAM access key']);
    assert.equal(data.nhiIdentities[1].metadata.credentialExpiry, key.ExpirationDate.toISOString());
    assert.equal(data.nhiIdentities[1].metadata.keyIdSuffix, '1234');
    assert.equal(data.nhiIdentities[2].metadata.lastUsedService, 's3');
});

test('only observed same-account IAM users survive a denied Bedrock key list', async () => {
    const { modules, config } = fixture();
    const arn = 'arn:aws:iam::1:user/demo';
    config.iamClient.send = async command => {
        if (command.constructor.name === 'GetUserCommand') return { User: { Arn: arn, UserName: 'demo', UserId: 'id' } };
        throw awsError('AccessDeniedException');
    };
    const caller = { resourceType: 'SERVICE_AGENT', callerKind: 'IAM_USER', resourceName: 'demo', callerArn: arn };
    const messages = [];
    await modules('nhiDiscovery').createNhiEnrichment(() => 200000).discoverUsers({
        caller, other: { ...caller, resourceName: 'foreign', callerArn: 'arn:aws:iam::2:user/foreign' }
    }, messages);
    assert.equal(messages.length, 1);
    const data = JSON.parse(messages[0].requestPayload);
    assert.equal(data.nhiIdentities[0].metadata.evidence, 'Bedrock invocation log');
    assert.match(data.discoveryWarnings.join(), /AccessDenied/);
});
