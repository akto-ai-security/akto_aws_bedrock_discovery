/**
 * Pure functions that turn a raw Bedrock model-invocation log entry into
 * AKTO-shaped conversation pairs. No AWS calls, no shared state.
 */
const { AWS_REGION, AWS_ACCOUNT_ID, MAX_TRACE_BYTES } = require('./config');

const { decodeModelOutput, extractTextFromContent, extractVisibleText } = require('./modelResponse');
const { openAiTurn } = require('./openAiInput');

/** Keep v4.6's minimum length for assembled replies, except explicit answer tags. */
function cleanAgentResponse(rawResponse, allowShort = false) {
    if (!rawResponse) return '';
    if (rawResponse.includes('<answer>') && rawResponse.includes('</answer>')) {
        const answer = rawResponse.substring(rawResponse.indexOf('<answer>') + 8, rawResponse.indexOf('</answer>')).trim();
        if (answer) return answer;
    }
    // Raw <thinking> scratch text with no <answer> — an in-progress step, not a real reply.
    if (rawResponse.includes('<thinking>') || rawResponse.includes('</thinking>')) return '';
    let cleaned = removeXMLTags(rawResponse, 'function_calls');
    cleaned = removeXMLTags(cleaned, 'function_results').trim();
    return allowShort || cleaned.length >= 10 ? cleaned : '';
}

/** Removes a named XML tag and everything between its open/close pair. */
function removeXMLTags(text, tag) {
    return text.replace(new RegExp(`<${tag}>.*?</${tag}>`, 'gs'), '');
}


/**
 * Keys a caller might plausibly use for a conversation identifier, in preference
 * order. Bedrock itself never emits one — requestMetadata is the only field in the
 * whole ModelInvocationLog schema that the caller populates, so an application that
 * wants its sessions visible has to put the id here. Spellings vary by SDK and
 * framework, so several are accepted rather than dictating one.
 */
const SESSION_METADATA_KEYS = [
    'sessionId', 'session_id', 'sessionID', 'session',
    'conversationId', 'conversation_id', 'threadId', 'thread_id'
];

/**
 * Reads the caller-supplied requestMetadata off a log entry.
 *
 * AWS caps it at 16 entries with keys and values of 256 characters each; those
 * caps are re-applied here rather than trusted, since this value is the one part
 * of the record that did not come from Bedrock.
 *
 * Returns the sanitized map plus whichever key looked like a session identifier,
 * so the caller gets a single normalized field regardless of the spelling used.
 */
function extractRequestMetadata(logEntry) {
    const raw = logEntry?.requestMetadata;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { metadata: {}, sessionId: '' };

    const metadata = {};
    for (const [key, value] of Object.entries(raw)) {
        if (Object.keys(metadata).length >= 16) break;
        if (typeof key !== 'string' || !key) continue;
        if (value === null || value === undefined || typeof value === 'object') continue;
        metadata[key.slice(0, 256)] = String(value).slice(0, 256);
    }

    let sessionId = '';
    for (const candidate of SESSION_METADATA_KEYS) {
        const hit = Object.keys(metadata).find((k) => k.toLowerCase() === candidate.toLowerCase());
        if (hit && metadata[hit]) { sessionId = metadata[hit]; break; }
    }
    return { metadata, sessionId };
}

/**
 * Extracts the one exchange this log entry actually represents: the assistant's
 * response (from the output field) paired with the most recent user message.
 *
 * Returns an array (0 or 1 pairs) because callers iterate it.
 */
function extractConversationPairs(logEntry, onSkip = () => {}, response = decodeModelOutput(logEntry.output?.outputBodyJson),
    turn = response.format && openAiTurn(logEntry.input?.inputBodyJson, response.format)) {
    const skip = (reason) => {
        onSkip(reason);
        return [];
    };
    if (response.status !== 'complete') return skip(response.status);

    const agentResponse = response.format ? response.text : cleanAgentResponse(response.text, !response.assembled);
    if (!agentResponse) return skip('emptyResponses');
    const messages = logEntry.input?.inputBodyJson?.messages;
    let userMessage;
    if (response.format) {
        if (!turn) return skip('unsupportedFormats');
        if (turn.question.trim()) userMessage = turn.question;
    } else if (!Array.isArray(messages)) {
        return skip('unsupportedFormats');
    } else if (response.assembled) {
        // v4.6 selected the last usable question independently of the trace boundary.
        for (const message of messages) {
            if (message?.role !== 'user') continue;
            const text = extractTextFromContent(message.content);
            if (text.trim() && !text.includes('<function_results>')) userMessage = text;
        }
    } else {
        const from = lastRealUserIndex(messages);
        if (from >= 0) userMessage = extractVisibleText(messages[from].content);
    }
    if (!userMessage) return skip('missingUserText');

    const arn = logEntry.identity?.arn || '';
    const requestMetadata = extractRequestMetadata(logEntry);
    return [{
        timestamp: logEntry.timestamp,
        requestId: logEntry.requestId,
        modelId: logEntry.modelId,
        arn,
        logType: '',
        agentId: '',
        harnessId: '',
        runtimeAgentId: '',
        harnessRoleSuffix: '',
        harnessName: '',
        operation: logEntry.operation || 'Unknown',
        accountId: logEntry.accountId || AWS_ACCOUNT_ID,
        region: logEntry.region || AWS_REGION,
        ...(response.format && { apiFormat: response.format }),
        inputTokenCount: (logEntry.input?.inputTokenCount ?? response.inputTokens) || 0,
        outputTokenCount: (logEntry.output?.outputTokenCount ?? response.outputTokens) || 0,
        awsMetadata: {},
        // The caller's own tags — the only route to a session id on this path.
        requestMetadata: requestMetadata.metadata,
        sessionId: requestMetadata.sessionId,
        userMessage,
        agentResponse,
        conversationTurns: turn?.turns ?? messages.length
    }];
}

/** Pulls an action-type label out of a tool call's input, if its schema has one — direct shape first, then one level into every input key. */
function extractToolActionType(input) {
    if (!input || typeof input !== 'object') return 'unknown';
    if (input.action?.type) return input.action.type;
    for (const value of Object.values(input)) {
        if (value?.action?.type) return value.action.type;
    }
    return 'unknown';
}

/**
 * Index of the last user message that is a real question rather than a tool result.
 *
 * That message is the one extractConversationPairs emits, so everything after it is
 * the work done to answer it — which is exactly the trace this log entry should
 * report. Returns -1 when there is no such message, in which case the caller keeps
 * the whole array rather than guessing.
 */
function lastRealUserIndex(messages, assembled = false) {
    for (let i = messages.length - 1; i >= 0; i--) {
        const message = messages[i];
        if (message?.role !== 'user') continue;
        const blocks = Array.isArray(message.content) ? message.content : [];
        if (assembled) {
            if (blocks.some(b => b && b.text !== undefined) && !blocks.some(b => b?.toolResult)) return i;
            continue;
        }
        if (blocks.some(b => b?.toolResult || b?.type === 'tool_result')) continue;
        const text = extractVisibleText(message.content);
        if (text.includes('<function_results>')) continue;
        // An unsupported latest question must not be paired with an older answer's prompt.
        return text.trim() ? i : -1;
    }
    return -1;
}

/**
 * Caps one trace so a single pathological conversation can never produce a message
 * too large for the downstream broker. Tool *results* are the bulk of the bytes, so
 * they are truncated (longest first) before anything structural is dropped: which
 * tools ran, in what order, is worth more than the full text of what they returned.
 */
function capTraceData(trace, maxBytes) {
    const size = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8');
    if (size(trace) <= maxBytes) return trace;

    const steps = [...(trace.executionFlow || [])];
    // Longest results first — one huge result is the usual cause.
    const order = steps
        .map((s, i) => ({ i, len: String(s.result || '').length }))
        .sort((a, b) => b.len - a.len);

    for (const { i } of order) {
        if (size(trace) <= maxBytes) break;
        const result = String(steps[i].result || '');
        if (result.length <= 200) continue;
        steps[i] = { ...steps[i], result: `${result.slice(0, 200)}…[truncated ${result.length - 200} chars]`, resultTruncated: true };
        trace = { ...trace, executionFlow: steps };
    }

    // Still too big — the step list itself is the problem, so keep the summary and
    // the first steps rather than emit something the broker will reject outright.
    if (size(trace) > maxBytes) {
        const kept = [];
        for (const step of steps) {
            kept.push(step);
            if (size({ ...trace, executionFlow: kept }) > maxBytes) { kept.pop(); break; }
        }
        trace = { ...trace, executionFlow: kept, executionFlowTruncated: { kept: kept.length, total: steps.length } };
    }
    return trace;
}

/**
 * Extracts the tool-call execution trace for a conversation pair, matching each
 * toolUse to its toolResult by toolUseId.
 *
 * Scoped to the exchange being reported, not the whole conversation. Bedrock resends
 * the entire history on every call, so walking all of it made message N carry the
 * tool results of turns 1…N — the same duplication extractConversationPairs already
 * removes for the conversation itself. On real client logs that was 88% of the
 * payload and grew without bound as a session went on. Each turn's tools still reach
 * AKTO exactly once, on the message for the turn they ran in.
 */
function extractTraceData(logEntry, botName, maxBytes = MAX_TRACE_BYTES, turn) {
    try {
        const allMessages = logEntry.input?.inputBodyJson?.messages || [];
        const output = logEntry.output?.outputBodyJson;
        if (turn === undefined) {
            const format = decodeModelOutput(output).format;
            if (format) turn = openAiTurn(logEntry.input?.inputBodyJson, format);
        }
        if (turn) return buildTrace(botName, turn.tools || [], turn.results, maxBytes);
        const assembled = Boolean(output?.output?.message);
        const resultText = assembled ? extractTextFromContent : extractVisibleText;
        const from = lastRealUserIndex(allMessages, assembled);
        const messages = from >= 0 ? allMessages.slice(from + 1) : allMessages;

        // The final invocation's history carries the intermediate calls and results.
        // Join within this turn only, never across unrelated requests or sessions.
        const resultsByToolUseId = new Map();
        const toolCalls = [];
        for (const message of messages) {
            if (!Array.isArray(message?.content)) continue;
            for (const block of message.content) {
                if (message.role === 'user') {
                    const result = block?.toolResult ?? (!assembled && block?.type === 'tool_result' ? block : null);
                    const id = result?.toolUseId ?? result?.tool_use_id;
                    if (id) resultsByToolUseId.set(id, resultText(result.content));
                } else if (message.role === 'assistant') {
                    const call = block?.toolUse ?? (!assembled && block?.type === 'tool_use' ? block : null);
                    if (call) toolCalls.push(call);
                }
            }
        }
        // v4.6 also traced a current tool request when there were no calls in history.
        if (assembled && !toolCalls.length && output.stopReason === 'tool_use') {
            for (const block of output.output.message.content || []) {
                if (block?.toolUse) toolCalls.push(block.toolUse);
            }
        }
        return buildTrace(botName, toolCalls, resultsByToolUseId, maxBytes);
    } catch (error) {
        console.warn(`⚠️ Trace extraction failed: ${error.message}`);
        return { executionFlow: [], toolsSummary: {} };
    }
}

function buildTrace(botName, toolCalls, resultsByToolUseId, maxBytes) {
    if (toolCalls.length === 0) return { executionFlow: [], toolsSummary: {} };
    const tools = new Set();
    const actions = new Set();
    const executionFlow = [{ step: 0, type: 'agent', name: botName, action: 'orchestrate', description: 'Agent orchestrating tool calls' }];

    toolCalls.forEach((item, i) => {
        const tool = item.name || 'unknown';
        const action = extractToolActionType(item.input);
        const toolUseId = item.toolUseId || item.id || '';
        executionFlow.push({ step: i + 1, type: 'tool-call', tool, action, toolUseId, result: resultsByToolUseId.get(toolUseId) || '' });
        tools.add(tool);
        actions.add(action);
    });

    return capTraceData({
        executionFlow,
        toolsSummary: {
            agentOrchestrator: botName,
            tools: [...tools],
            actions: [...actions],
            totalToolCalls: toolCalls.length,
            executionPattern: `${botName}→${[...tools].join('→')}`
        }
    }, maxBytes);
}

module.exports = {
    extractTextFromContent, cleanAgentResponse, removeXMLTags, extractConversationPairs, extractTraceData,
    lastRealUserIndex, capTraceData, extractRequestMetadata
};
