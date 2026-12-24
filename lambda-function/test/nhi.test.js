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
    const data = JSON.parse((await modules('nhiDiscovery').collect({ type: 'HARNESS', id: 'H' }, () => 200000)).requestPayload);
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

test('a credential declaration is independent of authentication and provider', async () => {
    const { modules, config } = fixture({ NHI_SECRET_PREFIX: 'integrations/' });
    const provider = core + 'token-vault/default/apikeycredentialprovider/linear';
    const arn = 'arn:aws:secretsmanager:us-east-1:1:secret:integrations/linear-123456';
    config.bedrockAgentCoreControlClient.send = async command => {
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
    const message = await modules('nhiDiscovery').collect({ type: 'API_KEY', id: provider, name: 'linear' }, () => 200000);
    const m = JSON.parse(message.requestPayload).nhiIdentities[0].metadata;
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

test('OAuth vendor comes from AWS and a client secret outside scope remains a reference', async () => {
    const { config, modules } = fixture();
    const id = core + 'token-vault/default/oauth2credentialprovider/gitlab';
    config.bedrockAgentCoreControlClient.send = async () => ({
        credentialProviderVendor: 'GitLab', clientSecretArn: { secretArn: 'arn:aws:secretsmanager:us-east-1:1:secret:external' }
    });
    let calls = 0;
    config.secretsClient.send = async () => { calls++; };
    const result = await modules('nhiDiscovery').collect({ type: 'OAUTH', id, name: 'gitlab' }, () => 200000);
    const data = JSON.parse(result.requestPayload).nhiIdentities[0].metadata;
    assert.equal(data.vendor, 'GitLab');
    assert.equal(data.credentialType, 'OAUTH');
    assert.equal(data.inspection, 'Reference only');
    assert.equal(calls, 0);
});

test('action groups remain version-specific and only executor policy metadata is sent', async () => {
    const { config, modules } = fixture();
    const fn = 'arn:aws:lambda:us-east-1:1:function:test';
    config.bedrockAgentClient.send = async command => {
        const { agentVersion } = command.input;
        switch (command.constructor.name) {
            case 'GetAgentCommand': return { agent };
            case 'ListTagsForResourceCommand': return { tags: { OwnerEmail: 'support@example.org' } };
            case 'ListAgentAliasesCommand': return { agentAliasSummaries: [{ agentAliasName: 'live', routingConfiguration: [{ agentVersion: '1' }] }] };
            case 'ListAgentVersionsCommand': return { agentVersionSummaries: [{ agentVersion: '1' }] };
            case 'GetAgentVersionCommand': return { agentVersion: { agentResourceRoleArn: role } };
            case 'ListAgentActionGroupsCommand': return { actionGroupSummaries: [{ actionGroupId: 'g' }] };
            case 'GetAgentActionGroupCommand': return { agentActionGroup: {
                actionGroupExecutor: agentVersion === '1' ? { lambda: fn } : { customControl: 'RETURN_CONTROL' },
                functionSchema: { functions: [{ name: 'status', description: 'PRIVATE' }] }
            } };
        }
    };
    config.lambdaClient.send = async command => command.constructor.name === 'ListTagsCommand' ?
        { Tags: { Owner: 'Ops' } } : { Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { Service: 'bedrock.amazonaws.com' } }] }) };
    const m = await modules('nhiDiscovery').collect({ type: 'AGENT', id: 'A' }, () => 200000);
    const p = JSON.parse(m.requestPayload);
    assert.equal(p.ownership.owner, 'support@example.org');
    assert.equal(p.agentVersions[0].actionGroups[0].executor, 'RETURN_CONTROL');
    assert.deepEqual(p.agentVersions[1].aliases, ['live']);
    const group = p.agentVersions[1].actionGroups[0];
    assert.equal(group.functionArn, fn);
    assert.equal(group.functionOwnership.owner, 'Ops');
    assert.deepEqual(group.invocationPolicy[0].principals, ['bedrock.amazonaws.com']);
    assert.doesNotMatch(JSON.stringify(m), /PRIVATE/);
});

test('optional ECS inspection filters task families and excludes command, environment and secret selectors', async () => {
    const { config, modules } = fixture({ NHI_TASK_FAMILY: 'tools' });
    const id = 'arn:aws:ecs:us-east-1:1:task-definition/tools:2';
    config.ecsClient.send = async command => command.constructor.name === 'ListTaskDefinitionsCommand' ?
        { taskDefinitionArns: [id, id.replace('tools:', 'tools-other:')] } : {
            tags: [{ key: 'owner', value: 'Support' }],
            taskDefinition: { taskRoleArn: role, containerDefinitions: [{ name: 'bridge', command: ['PRIVATE'],
                environment: [{ name: 'PASSWORD', value: 'PRIVATE' }], secrets: [{ valueFrom: 'arn:aws:secretsmanager:us-east-1:1:secret:tools-123456:PRIVATE::' }] }] }
        };
    const inventory = new Map();
    await modules('nhiMetadata').inventoryResources(inventory, () => 200000, {});
    assert.equal(inventory.size, 1);
    const message = await modules('nhiDiscovery').collect([...inventory.values()][0], () => 200000);
    const p = JSON.parse(message.requestPayload);
    assert.equal(p.ownership.owner, 'Support');
    assert.equal(p.nhiIdentities.length, 2);
    assert.doesNotMatch(JSON.stringify(message), /PRIVATE/);
});

test('history creator remains separate from model ownership', async () => {
    const { config, modules } = fixture({ NHI_CREATOR_HISTORY: 'true' });
    const id = 'arn:aws:bedrock:us-east-1:1:custom-model/demo';
    config.bedrockClient.send = async () => ({ tags: [{ key: 'Team', value: 'Models' }] });
    config.trailClient.send = async () => ({ Events: [{ Resources: [{ ResourceName: id }], Username: 'builder',
        EventName: 'CreateModelCustomizationJob', CloudTrailEvent: 'PRIVATE' }] });
    const message = await modules('nhiDiscovery').collect({ type: 'CUSTOM_MODEL', id, name: 'demo' }, () => 200000);
    const p = JSON.parse(message.requestPayload);
    assert.equal(p.ownership.owner, 'Models');
    assert.equal(p.creator.principal, 'builder');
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
    const m = await modules('nhiDiscovery').collect({ type: 'AGENT', id: 'A' }, () => 200000);
    const row = JSON.parse(m.requestPayload).nhiIdentities[0];
    assert.deepEqual(row.owner, { name: 'Ops' });
    assert.equal(row.metadata.policyOwners[0].owner, 'Security');
    assert.deepEqual(row.metadata.policySecretReferences.map(x => x.secretArn), [secret]);
    assert.equal(row.metadata.identityStatements[1].effect, 'Deny');
});

test('standalone inventory includes paginated providers, gateways and workload identity metadata', async () => {
    const { config, modules } = fixture();
    const workloadIdentityArn = core + 'workload-identity-directory/default/workload-identity/demo';
    config.bedrockAgentCoreControlClient.send = async cmd => {
        switch (cmd.constructor.name) {
            case 'ListGatewaysCommand': return { items: [{ name: 'test', gatewayId: 'demo' }] };
            case 'ListWorkloadIdentitiesCommand': return { workloadIdentities: [{ name: 'demo', workloadIdentityArn }] };
            case 'ListApiKeyCredentialProvidersCommand': return cmd.input.nextToken ? {
                credentialProviders: [{ name: 'asana', credentialProviderArn: core + 'token-vault/default/apikeycredentialprovider/asana' }]
            } : { nextToken: 'page2' };
            case 'ListTagsForResourceCommand': return { tags: { Owner: 'team' } };
            default: return {};
        }
    };
    const inventory = new Map();
    await modules('nhiMetadata').inventoryResources(inventory, () => 200000, {});
    assert.equal(inventory.size, 3);
    const m = await modules('nhiDiscovery').collect(inventory.get('WORKLOAD/' + workloadIdentityArn), () => 200000);
    const row = JSON.parse(m.requestPayload).nhiIdentities[0];
    assert.equal(row.source, workloadIdentityArn);
    assert.equal(row.agentName, undefined);
    assert.equal(row.owner.name, 'team');
});
