/** Synthetic provider fixtures only. The harness replaces S3 and the ingest endpoint. */
const assert = require('node:assert/strict');
const { gzipSync } = require('node:zlib');
const { check, acheck, done, section } = require('./assert-lite');
const { load, logEntry, mkFiles, quiet, invoke, awsError } = require('./harness');
const { decodeModelOutput } = require('../modelResponse');
const { extractConversationPairs } = load({}).modules('extractors.js');

const block = (index, content_block, ...deltas) => [
    { type: 'content_block_start', index, content_block },
    ...deltas.map(delta => ({ type: 'content_block_delta', index, delta })),
    { type: 'content_block_stop', index }
];
const textBlock = (index, ...parts) => block(index, { type: 'text', text: '' },
    ...parts.map(text => ({ type: 'text_delta', text })));
const stream = (blocks, stop_reason = 'end_turn') => [
    { type: 'message_start', message: { role: 'assistant' } },
    ...blocks,
    { type: 'message_delta', delta: { stop_reason } },
    { type: 'message_stop' }
];
const thinking = block(0, { type: 'thinking' },
    { type: 'thinking_delta', thinking: 'PRIVATE-THOUGHT' },
    { type: 'signature_delta', signature: 'PRIVATE-SIGNATURE' });
const call = { type: 'tool_use', id: 't1', name: 'lookup' };
const toolStep = stream([
    ...thinking, ...textBlock(1, 'Checking', ' now'),
    ...block(2, call, { type: 'input_json_delta', partial_json: 'PRIVATE-ARG' })
], 'tool_use');
const final = stream([...thinking, ...textBlock(1, 'All ', 'done'), ...textBlock(2, '!')]);
const operation = 'InvokeModelWithResponseStream';
const history = [
    { role: 'user', content: 'Earlier' },
    { role: 'assistant', content: [{ ...call, id: 'stale', name: 'old' }] },
    { role: 'user', content: [{ type: 'text', text: 'Check ' }, { type: 'text', text: 'it' }] },
    { role: 'assistant', content: [{ ...call, input: { secret: 'PRIVATE-ARG' } }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'done' }, { type: 'text', text: 'tool note' }] }
];
const entry = (outputBodyJson, messages = history) => logEntry({ operation, messages, output: { outputBodyJson } });
const converse = [
    { messageStart: { role: 'assistant' } },
    { contentBlockDelta: { contentBlockIndex: 0, delta: { reasoningContent: { text: 'PRIVATE-THOUGHT' } } } },
    { contentBlockStop: { contentBlockIndex: 0 } },
    { contentBlockDelta: { contentBlockIndex: 1, delta: { text: 'O' } } },
    { contentBlockDelta: { contentBlockIndex: 1, delta: { text: 'K' } } },
    { contentBlockStop: { contentBlockIndex: 1 } },
    { messageStop: { stopReason: 'end_turn' } }, { metadata: { usage: {} } }
];

async function run(entries, bodies = {}, env = {}, discoveredAgents = {}) {
    const reads = [], sent = [], warnings = [];
    const state = {
        files: mkFiles(1), logGroups: [], entriesFor: () => entries,
        manifest: JSON.stringify({ discoveredAgents }),
        rawBodyFor(key) {
            if (key === this.files[0].Key) return;
            reads.push(key);
            if (bodies[key] instanceof Error) throw bodies[key];
            return bodies[key];
        }
    };
    const restore = quiet();
    try {
        const { handler } = load(state, env);
        const post = global.fetch;
        global.fetch = async (url, options) => {
            sent.push(...JSON.parse(options.body).batchData);
            return post(url, options);
        };
        console.warn = console.error = (...args) => warnings.push(args.join(' '));
        const response = await invoke(handler);
        assert.equal(response.statusCode, 200);
        const { s3 } = JSON.parse(response.body);
        assert.equal(s3.filesDone, 1);
        return { sent, reads, traffic: s3.traffic, warnings: warnings.join('\n') };
    } finally {
        restore();
    }
}

(async () => {
    section('v4.6 assembled output.message compatibility');
    const assembled = (stopReason, content, messages) => entry({
        stopReason, output: { message: { role: 'assistant', content } }
    }, messages || [{ role: 'user', content: [{ text: 'first question' }, { text: 'other block' }] }]);
    for (const reason of ['end_turn', 'stop_sequence', 'max_tokens', 'guardrail_intervened', 'content_filtered', undefined]) {
        check('assembled output keeps the first text block for ' + reason, () => {
            const record = assembled(reason, [{ text: '' }, { text: 'original response' }, { text: 'second block' }]);
            const [pair] = extractConversationPairs(record);
            assert.equal(pair.agentResponse, 'original response');
            assert.equal(pair.userMessage, 'first question');
        });
    }
    check('assembled output keeps the 10 character threshold and answer-tag exception', () => {
        assert.deepEqual(extractConversationPairs(assembled('end_turn', [{ text: '123456789' }, { text: 'more' }])), []);
        assert.equal(extractConversationPairs(assembled('end_turn', [{ text: '1234567890' }]))[0].agentResponse, '1234567890');
        assert.equal(extractConversationPairs(assembled('end_turn', [{ text: '<answer>OK</answer>' }]))[0].agentResponse, 'OK');
    });
    check('assembled input keeps the last usable question even if the final block contains no text', () => {
        const record = assembled('end_turn', [{ text: 'an assembled answer' }], [
            { role: 'user', content: [{ text: 'earlier question' }] },
            { role: 'user', content: [{ text: '<function_results>result</function_results>' }] },
            { role: 'user', content: [{ image: {} }] }
        ]);
        assert.equal(extractConversationPairs(record)[0].userMessage, 'earlier question');
    });
    await acheck('assembled text with tool use keeps the original chat and trace alongside tool inventory', async () => {
        const toolUse = { toolUseId: 'a1', name: 'lookup', input: {} };
        const record = assembled('tool_use', [{ text: 'I will look this up.' }, { toolUse }]);
        const { sent, traffic } = await run([record]);
        assert.equal(traffic.toolSteps, 1);
        assert.equal(traffic.toolRequestsExtracted, 1);
        assert.equal(traffic.conversationsExtracted, 1);
        assert.equal(traffic.noConversation, 0);
        assert.equal(sent.filter(x => x.path === '/bedrock/tool/lookup').length, 1);
        const chats = sent.filter(x => JSON.parse(x.requestHeaders)['bedrock-operation'] === operation);
        assert.equal(chats.length, 1);
        const response = JSON.parse(chats[0].responsePayload);
        assert.equal(response.output.message.content[0].text, 'I will look this up.');
        assert.equal(response.awsMetadata.traceData.executionFlow[1].toolUseId, 'a1');
    });
    await acheck('a missing tool ID cannot suppress valid legacy text', async () => {
        const { traffic } = await run([assembled('tool_use', [{ text: 'This reply was visible.' }, { toolUse: { name: 'x' } }])]);
        assert.equal(traffic.toolRequestsExtracted, 0);
        assert.equal(traffic.conversationsExtracted, 1);
    });
    await acheck('detached assembled ConverseStream bodies keep the first tool result and the partial answer', async () => {
        const record = assembled('max_tokens', [{ text: 'partial reply here' }]);
        const messages = [
            { role: 'user', content: [{ text: 'question' }] },
            { role: 'assistant', content: [{ toolUse: { toolUseId: 'id', name: 'lookup' } }] },
            { role: 'user', content: [{ toolResult: { toolUseId: 'id', content: [{ text: 'first' }, { text: 'second' }] } }] }
        ];
        const { sent } = await run([{ ...record, operation: 'ConverseStream',
            input: { inputBodyS3Path: 's3://b/p/data/q.gz' }, output: { outputBodyS3Path: 's3://b/p/data/a.gz' }
        }], { 'p/data/q.gz': gzipSync(JSON.stringify({ messages })), 'p/data/a.gz': gzipSync(JSON.stringify(record.output.outputBodyJson)) });
        const chat = sent.find(x => JSON.parse(x.requestHeaders)['bedrock-operation'] === 'ConverseStream');
        const response = JSON.parse(chat.responsePayload);
        assert.equal(response.output.message.content[0].text, 'partial reply here');
        assert.equal(response.awsMetadata.traceData.executionFlow[1].result, 'first');
    });
    section('assembled messages and streamed responses');
    check('native Claude Messages accepts string input and keeps only visible text blocks', () => {
        const record = entry({ role: 'assistant', stop_reason: 'end_turn', content: [
            { type: 'thinking', text: 'PRIVATE' }, { type: 'text', text: 'Y' }, { type: 'text', text: 'es' }
        ] }, [{ role: 'user', content: 'question' }]);
        record.operation = 'InvokeModel';
        const [pair] = extractConversationPairs(record);
        assert.equal(pair.userMessage, 'question');
        assert.equal(pair.agentResponse, 'Yes');
    });
    check('a completed stream keeps text in order across blocks, ignoring thinking and signature', () =>
        assert.deepEqual(decodeModelOutput(final), { status: 'complete', text: 'All done!' }));
    check('a tool invocation with visible text is an intermediate step', () => {
        assert.deepEqual(decodeModelOutput(toolStep), {
            status: 'toolSteps', text: 'Checking now', tools: [{ id: 't1', name: 'lookup' }]
        });
        assert.deepEqual(extractConversationPairs(entry(toolStep)), []);
    });
    check('a tool block alone also identifies an intermediate assembled response', () =>
        assert.deepEqual(extractConversationPairs(entry({ role: 'assistant', content: [{ text: 'Wait' }, call] })), []));
    check('ConverseStream supports delta-only text starts and trailing metadata', () =>
        assert.deepEqual(decodeModelOutput(converse), { status: 'complete', text: 'OK' }));
    check('ConverseStream tool calls are never emitted as answers', () => {
        const tool = [converse[0], { contentBlockStart: { contentBlockIndex: 0, start: { toolUse: {} } } },
            { contentBlockDelta: { contentBlockIndex: 0, delta: { toolUse: { input: 'PRIVATE' } } } },
            converse[2], { messageStop: { stopReason: 'tool_use' } }];
        assert.equal(decodeModelOutput(tool).status, 'toolSteps');
    });
    check('a missing latest prompt cannot reuse an old question', () => {
        const messages = [...history, { role: 'user', content: [{ type: 'image' }] }];
        assert.deepEqual(extractConversationPairs(entry(final, messages)), []);
    });
    for (const [label, body, reason] of [
        ['truncated', final.slice(0, -1), 'incompleteStreams'],
        ['missing stop reason', [...final.slice(0, -2), final.at(-1)], 'incompleteStreams'],
        ['wrong block order', stream(textBlock(1, 'gap')), 'incompleteStreams'],
        ['error after text', [...final.slice(0, -2), { type: 'error' }], 'incompleteStreams'],
        ['duplicate end', [...final, final.at(-1)], 'incompleteStreams'],
        ['token limit', stream(textBlock(0, 'cut'), 'max_tokens'), 'nonFinalResponses'],
        ['guardrail', { role: 'assistant', content: 'blocked', stopReason: 'guardrail_intervened' }, 'nonFinalResponses'],
        ['reasoning only', stream(thinking), 'emptyResponses'],
        ['unknown format', { generated: 'guess' }, 'unsupportedFormats']
    ]) {
        check(label + ' cannot produce a completed exchange', () => {
            const reasons = [];
            assert.deepEqual(extractConversationPairs(entry(body), r => reasons.push(r)), []);
            assert.deepEqual(reasons, [reason]);
        });
    }

    section('S3 bodies through the handler and the existing ingest contract');
    const detached = name => ({ inputBodyS3Path: 's3://b/p/data/' + name });
    await acheck('one tool step and a final follow-up yield exactly one exchange with matching trace', async () => {
        const first = entry(toolStep, history.slice(0, 3));
        const last = { ...entry(final), requestId: 'final', requestMetadata: { sessionId: 'session' },
            input: detached('request.gz'), output: { outputBodyS3Path: 's3://b/p/data/response.gz' } };
        const { traffic, sent } = await run([first, last], {
            'p/data/request.gz': gzipSync(JSON.stringify({ messages: history })),
            'p/data/response.gz': gzipSync(JSON.stringify(final))
        });
        for (const key of ['inputBodiesFetched', 'outputBodiesFetched', 'toolSteps', 'conversationsExtracted', 'noConversation']) {
            assert.equal(traffic[key], 1, key);
        }
        assert.doesNotMatch(JSON.stringify(sent), /PRIVATE|Checking now|stale/);
        const tools = sent.filter(m => m.path === '/bedrock/tool/lookup');
        assert.equal(tools.length, 1);
        assert.equal(traffic.toolRequestsExtracted, 1);
        const conversations = sent.filter(m => JSON.parse(m.requestHeaders)['bedrock-operation'] === operation);
        assert.equal(conversations.length, 1);
        const [message] = conversations;
        const headers = JSON.parse(message.requestHeaders);
        assert.equal(headers['bedrock-operation'], operation);
        assert.equal(headers['X-Request-Id'], 'final');
        assert.equal(headers['bedrock-session-id'], 'session');
        assert.equal(JSON.parse(message.requestPayload).messages[0].content, 'Check it');
        const response = JSON.parse(message.responsePayload);
        assert.equal(response.output.message.content[0].text, 'All done!');
        const trace = response.awsMetadata.traceData;
        assert.deepEqual(trace.toolsSummary.tools, ['lookup']);
        assert.equal(trace.executionFlow[1].result, 'done');
        assert.equal(JSON.parse(tools[0].tag)['bot-name'], JSON.parse(message.tag)['bot-name']);
        assert.equal(JSON.parse(tools[0].responsePayload).toolUseId, trace.executionFlow[1].toolUseId);
    });
    await acheck('Bash inventory needs no detached input, no final invocation and no tool arguments', async () => {
        const bash = { type: 'tool_use', id: 'toolu_bdrk_demo_01', name: 'Bash', input: {} };
        const events = stream([...thinking, ...textBlock(1, 'PRIVATE-CHAT'), ...block(2, bash,
            ...Array.from({ length: 55 }, () => ({ type: 'input_json_delta', partial_json: 'PRIVATE-ARG' })))], 'tool_use');
        const first = { ...entry(events), input: detached('denied'), requestId: 'one' };
        const { traffic, sent, reads } = await run([first, first], { 'p/data/denied': awsError('AccessDenied') });
        assert.deepEqual(reads, []);
        assert.equal(traffic.toolRequestsExtracted, 1);
        assert.equal(traffic.conversationsExtracted, 0);
        assert.equal(sent.length, 1);
        const [msg] = sent;
        assert.equal(msg.path, '/bedrock/tool/Bash');
        assert.equal(msg.method, 'POST');
        assert.equal(msg.publishToGuardrails, false);
        assert.equal(msg.requestPayload, '{}');
        assert.deepEqual(JSON.parse(msg.responsePayload), { toolName: 'Bash', toolUseId: bash.id, status: 'requested' });
        const headers = JSON.parse(msg.requestHeaders);
        assert.equal(headers['bedrock-operation'], 'TOOL_REQUEST');
        assert.equal(headers['bedrock-source-operation'], operation);
        assert.equal(headers['bedrock-invocation-id'], 'one');
        assert.equal(headers['X-Request-Id'], 'one:tool:' + bash.id);
        assert.equal(JSON.parse(msg.tag)['bot-name'], 'app-role');
        assert.doesNotMatch(JSON.stringify(msg), /PRIVATE|awsMetadata|messages|tool_result/);
    });
    await acheck('native Claude preserves parallel calls, deduplicates IDs and never emits history', async () => {
        const output = { role: 'assistant', stop_reason: 'tool_use', content: [
            call, call, { ...call, id: 't2' }, { ...call, id: 't3', name: 'Read' }
        ] };
        const { sent } = await run([{ ...entry(output), operation: 'InvokeModel' }]);
        assert.deepEqual(sent.map(m => m.path), ['/bedrock/tool/lookup', '/bedrock/tool/lookup', '/bedrock/tool/Read']);
        assert.equal(new Set(sent.map(m => JSON.parse(m.requestHeaders)['X-Request-Id'])).size, 3);
        assert.doesNotMatch(JSON.stringify(sent), /PRIVATE|stale/);
    });
    await acheck('Converse and ConverseStream extract requested tools from inline and detached outputs', async () => {
        const use = { toolUseId: 'one', name: 'get_weather', input: { secret: 'PRIVATE' } };
        const events = [converse[0], { contentBlockStart: { contentBlockIndex: 0, start: { toolUse: use } } },
            { contentBlockDelta: { contentBlockIndex: 0, delta: { toolUse: { input: 'PRIVATE' } } } },
            converse[2], { messageStop: { stopReason: 'tool_use' } }, { metadata: {} }];
        const body = { output: { message: { role: 'assistant', content: [{ toolUse: use }] } }, stopReason: 'tool_use' };
        const { sent } = await run([{ ...entry(body), operation: 'Converse' },
            { ...entry(null), operation: 'ConverseStream', requestId: 'next', output: { outputBodyS3Path: 's3://b/p/data/events' } }
        ], { 'p/data/events': gzipSync(JSON.stringify(events)) });
        assert.deepEqual(sent.map(m => m.path), ['/bedrock/tool/get_weather', '/bedrock/tool/get_weather']);
        assert.doesNotMatch(JSON.stringify(sent), /PRIVATE/);
    });
    await acheck('a bad name, missing tool ID, missing request ID or interrupted output creates no endpoint', async () => {
        const unsafe = ['../bad', '.', '..', 'bad?query', 'bad/name', 'bad#fragment', 'a'.repeat(129), ''].map(
            (name, i) => ({ ...call, name, id: 'bad-' + i }));
        const { sent } = await run([entry({ role: 'assistant', stop_reason: 'tool_use', content: [...unsafe, { ...call, id: '' }] }),
            entry(toolStep.slice(0, -1)), entry(stream(block(0, call), 'max_tokens')),
            { ...entry(toolStep), requestId: '' }, { ...entry(toolStep), identity: {} }]);
        assert.equal(sent.length, 0);
    });
    await acheck('tool records respect the existing direct model traffic opt-out', async () => {
        const { sent } = await run([entry(toolStep)], {}, { INGEST_SERVICE_AGENT_TRAFFIC: 'false' });
        assert.equal(sent.length, 0);
    });
    await acheck('a mapped agent owns the tool and an ambiguous shared role cannot claim it', async () => {
        const agent = id => ({ resourceId: id, resourceType: 'AGENT', resourceName: 'agent-' + id,
            roleName: 'app-role', executionRoleArn: 'arn:aws:iam::1:role/app-role' });
        const agents = { 'agent-ABC': agent('ABC') };
        const { sent } = await run([entry(toolStep)], {}, {}, agents);
        assert.equal(sent.length, 1);
        const tags = JSON.parse(sent[0].tag);
        assert.equal(tags['bot-name'], 'agent-ABC');
        assert.equal(tags['agent-id'], 'ABC');
        const shared = await run([entry(toolStep)], {}, {}, { ...agents, 'agent-DEF': agent('DEF') });
        assert.equal(shared.sent.length, 0);
    });
    await acheck('inline wins over references, plain JSON and gzip without extension work', async () => {
        const inline = entry(final);
        Object.assign(inline.input, detached('unused'));
        const other = { ...entry(converse), requestId: 'other', operation: 'ConverseStream',
            input: detached('request.gz'), output: { outputBodyS3Path: 's3://b/p/data/response' } };
        const { reads, traffic } = await run([inline, other], {
            'p/data/request.gz': Buffer.from(JSON.stringify({ messages: history })),
            'p/data/response': gzipSync(JSON.stringify(converse))
        });
        assert.deepEqual(reads, ['p/data/response', 'p/data/request.gz']);
        assert.equal(traffic.conversationsExtracted, 2);
    });
    await acheck('missing or inaccessible bodies get distinct counters, with no body or path in warnings', async () => {
        const entries = [
            ...['PRIVATE-denied', 'absent', 'failed', 'bad.gz', 'json'].map(name => ({ ...entry(final), input: detached(name) })),
            { ...entry(final), input: {} }, { ...entry(final), output: {} },
            { ...entry(final), input: { inputBodyS3Path: 's3://other/p/data/key' } },
            { ...entry(final), input: { inputBodyS3Path: 's3://b/outside/key' } },
            { ...entry(final), input: { inputBodyS3Path: 'invalid' } }
        ];
        const { reads, traffic, warnings, sent } = await run(entries, {
            'p/data/PRIVATE-denied': awsError('AccessDenied', 'PRIVATE-DETAIL'),
            'p/data/absent': awsError('NoSuchKey'), 'p/data/failed': awsError('Other'),
            'p/data/bad.gz': gzipSync('broken').subarray(0, 8), 'p/data/json': Buffer.from('PRIVATE:invalid')
        });
        for (const key of ['s3AccessDenied', 's3NotFound', 's3ReadFailures', 'decompressionFailures',
            'invalidBodyJson', 'missingInput', 'missingOutput']) assert.equal(traffic[key], 1, key);
        assert.equal(traffic.invalidBodyReferences, 3);
        assert.equal(reads.length, 5);
        assert.equal(traffic.noConversation, 0);
        assert.equal(sent.length, 0);
        assert.doesNotMatch(warnings, /PRIVATE|s3:\/\//);
    });
    await acheck('a large detached prompt succeeds and an oversized response does not block the next entry', async () => {
        const large = { messages: [{ role: 'user', content: 'x'.repeat(200 * 1024) }] };
        const { traffic } = await run([
            { ...entry(final), output: { outputBodyS3Path: 's3://b/p/data/large.gz' } },
            { ...entry(final), requestId: 'next', input: detached('valid.gz') }
        ], {
            'p/data/large.gz': gzipSync(Buffer.alloc(32 * 1024 * 1024 + 1)),
            'p/data/valid.gz': gzipSync(JSON.stringify(large))
        });
        assert.equal(traffic.oversizedBodies, 1);
        assert.equal(traffic.inputBodiesFetched, 1);
        assert.equal(traffic.conversationsExtracted, 1);
    });
    await acheck('summary distinguishes unsupported input, an absent question, and a partial stream', async () => {
        const { traffic, sent } = await run([
            { ...entry(final), input: { inputBodyJson: { prompt: 'legacy prompt' } } },
            entry(final, history.slice(3)), entry(final.slice(0, -1))
        ]);
        assert.equal(traffic.unsupportedFormats, 1);
        assert.equal(traffic.missingUserText, 1);
        assert.equal(traffic.incompleteStreams, 1);
        assert.equal(traffic.noConversation, 3);
        assert.equal(sent.length, 0);
    });
    done();
})();
