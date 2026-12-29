const { test } = require('node:test');
const assert = require('node:assert/strict');
const { gzipSync } = require('node:zlib');
const { load, logEntry, mkFiles, quiet, invoke } = require('./harness');
const { decodeModelOutput } = require('../modelResponse');
const { extractConversationPairs, extractTraceData } = require('../extractors');

const question = { role: 'user', content: 'Find it' };
const msg = content => ({ role: 'assistant', content });
const call = (id, name = 'lookup') => ({ type: 'function', id, function: { name, arguments: 'PRIVATE' } });
const fn = (id, name = 'lookup') => ({ type: 'function_call', call_id: id, name, arguments: 'PRIVATE', status: 'completed' });
const chat = (message, finish_reason = 'stop') => ({
    object: 'chat.completion', choices: [{ index: 0, message, finish_reason }]
});
const chunk = (delta, finish_reason = null, index = 0) => ({
    object: 'chat.completion.chunk', choices: [{ index, delta, finish_reason }]
});
const answer = text => ({ type: 'message', role: 'assistant', status: 'completed',
    content: [{ type: 'output_text', text }] });
const response = (...output) => ({ object: 'response', status: 'completed', output });
const completed = (...items) => ({ type: 'response.completed', response: response(...items) });
const entry = (input, output, operation = 'InvokeModel') => ({
    ...logEntry({ operation, modelId: 'openai.gpt-oss-120b-1:0' }),
    input: { inputBodyJson: input }, output: { outputBodyJson: output }
});
const pairs = (input, output) => extractConversationPairs(entry(input, output));
const status = body => decodeModelOutput(body).status;

async function run(entries, bodies = {}) {
    const restore = quiet();
    const original = global.fetch;
    try {
        const state = { files: mkFiles(1), logGroups: [], entriesFor: () => entries,
            rawBodyFor: key => bodies[key] && gzipSync(JSON.stringify(bodies[key])) };
        const { handler } = load(state, { BEDROCK_FORMAT_DIAGNOSTICS: 'true' });
        const send = global.fetch;
        const messages = [], diagnostics = [];
        global.fetch = async (url, options) => {
            if (url.endsWith('/bedrock/diagnostics')) {
                diagnostics.push(JSON.parse(options.body));
                return { ok: true };
            }
            messages.push(...JSON.parse(options.body).batchData);
            return send(url, options);
        };
        const result = await invoke(handler);
        assert.equal(result.statusCode, 200);
        const delivered = messages.length;
        assert.equal((await invoke(handler)).statusCode, 200);
        assert.equal(messages.length, delivered);
        assert.deepEqual(diagnostics, []);
        return { traffic: JSON.parse(result.body).s3.traffic, messages };
    } finally {
        global.fetch = original;
        restore();
    }
}

test('Chat selects the primary choice and the last real user question', () => {
    const body = chat({ ...msg('OK'), reasoning_content: 'PRIVATE' });
    body.choices.unshift({ index: 1, message: msg('other'), finish_reason: 'stop' });
    body.usage = { prompt_tokens: 7, completion_tokens: 4 };
    const [pair] = pairs({ messages: [question, { role: 'user', content: [
        { type: 'text', text: 'New ' }, { type: 'image_url', text: 'PRIVATE' }, { type: 'text', text: 'task' }
    ] }, { role: 'developer', content: 'PRIVATE' }] }, body);
    assert.equal(pair.userMessage, 'New task');
    assert.equal(pair.agentResponse, 'OK');
    assert.equal(pair.inputTokenCount, 7);
    assert.equal(pair.outputTokenCount, 4);
    assert.equal(pairs({ messages: [question, { role: 'user', content: [] }] }, body).length, 0);
});

test('Chat stream joins split tokens, removes reasoning across chunks and accepts trailing usage', () => {
    const [pair] = pairs({ messages: [question] }, [
        chunk({ role: 'assistant' }), chunk({ content: '<reas' }), chunk({ content: 'oning>PRIVATE' }),
        chunk({ content: 'other' }, 'stop', 1), chunk({ content: '</reasoning>O' }), chunk({ content: 'K' }, 'stop'),
        { choices: [], usage: { completion_tokens: 3 } }
    ]);
    assert.equal(pair.agentResponse, 'OK');
    assert.equal(pair.outputTokenCount, 3);
});

test('Chat tool requests yield only valid identifiers and never a chat', () => {
    const body = chat({ ...msg('Checking'), tool_calls: [call('a'), call('a'), call('b', '../bad')] }, 'tool_calls');
    assert.deepEqual(decodeModelOutput(body).tools, [{ id: 'a', name: 'lookup' }]);
    assert.deepEqual(pairs({ messages: [question] }, body), []);
});

test('Chat stream joins parallel tool names by index without arguments', () => {
    const body = [
        chunk({ tool_calls: [{ ...call('a', 'look'), index: 0 }, { ...call('b', 'read'), index: 1 }] }),
        chunk({ tool_calls: [{ index: 1, function: { arguments: 'PRIVATE' } }, { index: 0, function: { name: 'up' } }] }),
        chunk({}, 'tool_calls')
    ];
    assert.deepEqual(decodeModelOutput(body).tools, [{ id: 'a', name: 'lookup' }, { id: 'b', name: 'read' }]);
    assert.equal(status(body.slice(0, 2)), 'incompleteStreams');
    assert.equal(decodeModelOutput([...body.slice(0, 2), chunk({}, 'length')]).tools, undefined);
});

test('Responses accepts string and typed input, visible output only, and excludes hidden reasoning', () => {
    const body = response({ type: 'reasoning', text: 'PRIVATE' }, answer('All '), answer('done'));
    body.usage = { input_tokens: 6, output_tokens: 2 };
    for (const input of ['New task', [question, { role: 'user', content: [
        { type: 'input_text', text: 'New ' }, { type: 'input_image', text: 'PRIVATE' }, { type: 'input_text', text: 'task' }
    ] }]]) {
        const [pair] = pairs({ input }, body);
        assert.equal(pair.userMessage, 'New task');
        assert.equal(pair.agentResponse, 'All done');
        assert.equal(pair.inputTokenCount, 6);
        assert.equal(pair.outputTokenCount, 2);
    }
});

const delta = (text, output_index = 0, content_index = 0) =>
    ({ type: 'response.output_text.delta', output_index, content_index, delta: text });
test('Responses prefers a completed snapshot once and can assemble indexed deltas', () => {
    const deltas = [delta('B', 1), delta('A'), delta('C', 1, 1)];
    assert.equal(decodeModelOutput([...deltas, completed(answer('ABC'))]).text, 'ABC');
    assert.equal(decodeModelOutput([...deltas, { type: 'response.completed' }]).text, 'ABC');
    assert.equal(status(deltas), 'incompleteStreams');
});

test('Responses requires terminal success for parallel function calls', () => {
    const events = [fn('a'), fn('b', 'read')].map((item, output_index) =>
        ({ type: 'response.output_item.done', item, output_index }));
    const expected = [{ id: 'a', name: 'lookup' }, { id: 'b', name: 'read' }];
    assert.deepEqual(decodeModelOutput(response(fn('a'), fn('b', 'read'))).tools, expected);
    assert.deepEqual(decodeModelOutput([...events, { type: 'response.completed' }]).tools, expected);
    assert.equal(status(events), 'incompleteStreams');
    assert.equal(decodeModelOutput([...events, { type: 'response.failed' }]).tools, undefined);
});

test('Responses never turns working commentary into a final answer', () => {
    const progress = { ...answer('PRIVATE'), phase: 'commentary' };
    assert.equal(status(response(progress)), 'emptyResponses');
    assert.equal(decodeModelOutput(response(progress, { ...answer('OK'), phase: 'final_answer' })).text, 'OK');
    assert.equal(status(response(progress, fn('a'))), 'toolSteps');
});

test('ambiguous choices, interrupted sequences and mixed stream IDs cannot create a chat', () => {
    const finish = { type: 'response.completed' };
    const primary = chat(msg('first')).choices[0];
    for (const body of [
        { choices: [primary, primary] },
        [{ ...chunk(msg('one')), id: 'a' }, { ...chunk({}, 'stop'), id: 'b' }],
        [{ ...delta('one'), sequence_number: 1 }, { ...finish, sequence_number: 3 }],
        [{ ...delta('one'), item_id: 'a' }, { ...delta('two'), item_id: 'b' }, finish],
        [delta('two', 1), finish], [delta('two', 0, 1), finish],
        [{ type: 'response.output_item.added', output_index: 0, item: fn('a') }, finish],
        [{ type: 'response.created', response: { id: 'a' } }, { ...finish, response: { ...response(answer('OK')), id: 'b' } }]
    ]) {
        assert.notEqual(status(body), 'complete');
        assert.equal(decodeModelOutput(body).tools, undefined);
    }
});

test('follow-ups without a user question cannot borrow a previous request', () => {
    const reasons = [];
    const data = entry({ previous_response_id: 'old', input: [{ type: 'function_call_output', call_id: 'a', output: 'PRIVATE' }] },
        response(answer('done')));
    assert.deepEqual(extractConversationPairs(data, reason => reasons.push(reason)), []);
    assert.deepEqual(reasons, ['missingUserText']);
});

test('only matching tools and results in this turn reach the trace', () => {
    for (const record of [
        entry({ messages: [question, { role: 'assistant', tool_calls: [call('old')] }, question,
            { role: 'assistant', tool_calls: [call('a')] }, { role: 'tool', tool_call_id: 'a', content: 'found' }] }, chat(msg('done'))),
        entry({ input: [question, fn('old'), question, fn('a'), { type: 'function_call_output', call_id: 'a', output: 'found' }] },
            response(answer('done')))
    ]) {
        const trace = extractTraceData(record, 'bot');
        assert.deepEqual(trace.toolsSummary.tools, ['lookup']);
        assert.equal(trace.executionFlow[1].toolUseId, 'a');
        assert.equal(trace.executionFlow[1].result, 'found');
        assert.doesNotMatch(JSON.stringify(trace), /PRIVATE|old/);
    }
});

test('blocked, partial, erroneous, ambiguous and malformed output yields no chat or tool inventory', () => {
    for (const body of [chat(msg('no'), 'length'), chat(msg('no'), 'content_filter'), chat(msg('<reasoning>PRIVATE')),
        chat(msg('PRIVATE</reasoning>')), chat({ ...msg('no'), refusal: 'blocked' }), [chunk(msg('partial'))],
        [chunk(msg('no'), 'stop'), { error: {} }], [chunk(msg('no'), 'stop'), chunk(msg('more'))],
        { ...response(answer('no')), status: 'incomplete' }, response({ ...fn('a'), status: 'in_progress' }),
        [delta('partial'), { type: 'response.incomplete' }], [delta('no'), { type: 'error' }, completed(answer('no'))],
        response({ type: 'reasoning', text: 'PRIVATE' }), response({ ...answer('no'), role: 'user' }),
        { choices: [{ text: 'legacy' }] }, null, {}, [null]]) {
        const decoded = decodeModelOutput(body);
        assert.notEqual(decoded.status, 'complete');
        assert.equal(decoded.tools, undefined);
    }
});

test('full handler delivers Chat and Responses through the existing Bedrock inventory and trace contract', async () => {
    for (const isChat of [true, false]) {
        const operation = isChat ? 'ChatCompletions' : 'Responses';
        const modelId = isChat ? 'openai.gpt-oss-120b-1:0' : 'synthetic.responses-model';
        const tool = isChat ? chat({ ...msg(null), tool_calls: [call('c1')] }, 'tool_calls') : response(fn('c1'));
        const history = isChat ? { messages: [question, { role: 'assistant', tool_calls: [call('c1')] },
            { role: 'tool', tool_call_id: 'c1', content: 'found' }] }
            : { input: [question, fn('c1'), { type: 'function_call_output', call_id: 'c1', output: 'found' }] };
        const reply = isChat ? [chunk(msg('O')), chunk({ content: 'K' }, 'stop')] : [delta('OK'), completed(answer('OK'))];
        const step = { ...entry(null, tool, operation), modelId, requestId: 'step' };
        const last = { ...logEntry({ operation, requestId: 'last', modelId }), requestMetadata: { sessionId: 'session' },
            input: { inputBodyS3Path: 's3://b/p/input.gz', inputTokenCount: 18 },
            output: { outputBodyS3Path: 's3://b/p/output.gz', outputTokenCount: 4 } };
        const { messages, traffic } = await run([step, last], { 'p/input.gz': history, 'p/output.gz': reply });
        assert.equal(traffic[isChat ? 'chatCompletions' : 'responses'], 2);
        assert.equal(traffic.conversationsExtracted, 1);
        assert.equal(traffic.toolRequestsExtracted, 1);
        assert.equal(traffic.inputBodiesFetched, 1);
        assert.equal(traffic.outputBodiesFetched, 1);
        assert.equal(traffic.unsupportedFormats, 0);
        const inventory = messages.find(m => m.path === '/bedrock/tool/lookup');
        assert.equal(inventory.requestPayload, '{}');
        assert.equal(inventory.publishToGuardrails, false);
        assert.equal(JSON.parse(inventory.requestHeaders)['X-Request-Id'], 'step:tool:c1');
        const out = messages.find(m => JSON.parse(m.requestHeaders)['X-Request-Id'] === 'last');
        assert.equal(out.path, isChat ? '/openai/v1/chat/completions' : '/openai/v1/responses');
        const tags = JSON.parse(out.tag);
        assert.equal(tags.model, modelId);
        assert.equal(tags.source, 'AWS_BEDROCK');
        assert.equal(tags['bot-name'], JSON.parse(inventory.tag)['bot-name']);
        assert.equal(tags['session-id'], 'session');
        assert.equal(JSON.parse(out.requestPayload).messages[0].content, 'Find it');
        const body = JSON.parse(out.responsePayload);
        assert.equal(body.output.message.content[0].text, 'OK');
        assert.deepEqual(body.usage, { inputTokens: 18, outputTokens: 4 });
        assert.equal(body.awsMetadata.traceData.executionFlow[1].toolUseId, 'c1');
        assert.doesNotMatch(JSON.stringify(messages), /PRIVATE/);
    }
});

test('native operations and caller identity survive mixed API and model traffic', async () => {
    const first = entry({ messages: [question] }, chat(msg('<reasoning>PRIVATE</reasoning>A')));
    const second = { ...entry({ input: 'Other' }, response(answer('B')), 'InvokeModelWithResponseStream'),
        modelId: 'synthetic.second-model', requestId: 'second' };
    const { messages, traffic } = await run([first, second, logEntry({ i: 3 })]);
    assert.equal(traffic.conversationsExtracted, 3);
    const rows = messages.filter(m => JSON.parse(m.requestHeaders)['bedrock-operation'] !== 'DISCOVERY');
    assert.equal(rows[0].path, '/model/' + first.modelId + '/invoke');
    assert.equal(rows[1].path, '/model/' + second.modelId + '/invoke-with-response-stream');
    assert.equal(new Set(rows.map(m => JSON.parse(m.tag)['bot-name'])).size, 1);
    assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|Copilot|Codex/);
});

test('isolated requests with the same call ID produce distinct inventory, with a replay skipped', async () => {
    const first = entry({}, response(fn('a')));
    const { messages } = await run([first, first, { ...first, requestId: 'other' }]);
    const inventory = messages.filter(m => m.path === '/bedrock/tool/lookup');
    assert.equal(inventory.length, 2);
    assert.equal(new Set(inventory.map(m => JSON.parse(m.requestHeaders)['X-Request-Id'])).size, 2);
});

test('alternative output shapes cannot override existing Bedrock decoders', () => {
    const legacy = logEntry().output.outputBodyJson;
    assert.deepEqual(decodeModelOutput({ ...chat(msg('unrelated')), ...legacy }), decodeModelOutput(legacy));
    const claude = { role: 'assistant', content: 'OK', stop_reason: 'end_turn' };
    assert.deepEqual(decodeModelOutput({ ...claude, ...response(answer('other')) }), decodeModelOutput(claude));
});
