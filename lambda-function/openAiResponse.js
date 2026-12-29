/**
 * OpenAI-compatible model bodies delivered by Bedrock. The API shape is not
 * evidence of a particular client (Codex, Copilot, etc.) or caller identity.
 */
const { addTool } = require('./toolRequest');

const unsupported = Object.freeze({ status: 'unsupportedFormats' });
const incomplete = Object.freeze({ status: 'incompleteStreams' });
const nonFinal = Object.freeze({ status: 'nonFinalResponses' });
const validIndex = value => Number.isSafeInteger(value) && value >= 0;
const failed = item => item?.error || item?.type === 'error' || item?.modelStreamErrorException;

function decodeOpenAI(body) {
    const stream = Array.isArray(body);
    const first = stream ? body[0] : body;
    if (Array.isArray(first?.choices)) {
        const result = stream ? chatStream(body) : chatCompletion(body);
        return { ...result, format: 'chatCompletions' };
    }
    const isResponses = stream
        ? typeof first?.type === 'string' && first.type.startsWith('response.')
        : first?.object === 'response' || (Array.isArray(first?.output) && first.status);
    if (isResponses) {
        const result = stream ? responsesStream(body) : responsesOutput(body);
        return { ...result, format: 'responses' };
    }
    return unsupported;
}

// Native InvokeModel can inline reasoning. Scan once after joining the deltas
// so a tag can span chunks. Reject mismatched boundaries rather than leak text.
function visibleReply(raw, usage) {
    let open;
    let start = 0;
    const visible = [];
    for (const match of raw.matchAll(/<(\/?)(reasoning|think|thinking)>/gi)) {
        const name = match[2].toLowerCase();
        if (match[1]) {
            if (open !== name) return nonFinal;
            open = null;
            start = match.index + match[0].length;
        } else {
            if (open) return nonFinal;
            visible.push(raw.slice(start, match.index));
            open = name;
        }
    }
    if (open) return nonFinal;
    visible.push(raw.slice(start));
    const text = visible.join('').trim();
    if (!text) return { status: 'emptyResponses' };
    const count = n => validIndex(n) ? n : 0;
    return {
        status: 'complete', text,
        inputTokens: count(usage?.prompt_tokens ?? usage?.input_tokens),
        outputTokens: count(usage?.completion_tokens ?? usage?.output_tokens)
    };
}

function primary(choices) {
    // One exchange per invocation. Never concatenate alternative completions.
    if (choices.length === 1 && choices[0]?.index == null) return choices[0];
    const candidates = choices.filter(choice => choice?.index === 0);
    return candidates.length === 1 ? candidates[0] : null;
}

function chatCompletion(body) {
    if (failed(body)) return nonFinal;
    const choice = primary(body.choices);
    const message = choice?.message;
    if (message?.role !== 'assistant') return unsupported;
    if (message.refusal) return nonFinal;
    if (choice.finish_reason === 'tool_calls') {
        if (!Array.isArray(message.tool_calls) || !message.tool_calls.length) return unsupported;
        const tools = new Map();
        for (const call of message.tool_calls) {
            if (call?.type === 'function') addTool(tools, { id: call.id, name: call.function?.name });
        }
        return tools.size ? { status: 'toolSteps', tools: [...tools.values()] } : unsupported;
    }
    if (choice.finish_reason !== 'stop' || message.tool_calls?.length || message.function_call) return nonFinal;
    return typeof message.content === 'string' ? visibleReply(message.content, body.usage) : unsupported;
}

function chatStream(events) {
    const parts = [];
    const calls = new Map();
    let reason, usage, streamId;
    for (const event of events) {
        if (!Array.isArray(event?.choices) || failed(event)) return incomplete;
        if (streamId && event.id && event.id !== streamId) return incomplete;
        streamId ??= event.id;
        usage = event.usage ?? usage;
        if (!event.choices.length && event.usage) continue;
        const choice = primary(event.choices);
        if (!choice) {
            if (event.choices.length && event.choices.every(c => validIndex(c?.index) && c.index > 0)) continue;
            return incomplete;
        }
        const delta = choice.delta;
        if (reason || !delta || (delta.role && delta.role !== 'assistant')) return incomplete;
        if (delta.refusal || delta.function_call) return nonFinal;
        if (delta.content != null) {
            if (typeof delta.content !== 'string') return unsupported;
            parts.push(delta.content);
        }
        if (delta.tool_calls != null) {
            if (!Array.isArray(delta.tool_calls)) return unsupported;
            for (const piece of delta.tool_calls) {
                if (!validIndex(piece?.index)) return incomplete;
                const call = calls.get(piece.index) || { type: 'function', function: { name: '' } };
                if (piece.type && piece.type !== 'function') return unsupported;
                if (piece.id && call.id && piece.id !== call.id) return incomplete;
                call.id ??= piece.id;
                const name = piece.function?.name ?? '';
                if (typeof name !== 'string' || call.function.name.length + name.length > 128) return incomplete;
                call.function.name += name;
                calls.set(piece.index, call);
            }
        }
        reason = choice.finish_reason;
    }
    if (!reason) return incomplete;
    const message = { role: 'assistant', content: parts.join(''), tool_calls: [...calls.values()] };
    return chatCompletion({ choices: [{ message, finish_reason: reason }], usage });
}

function responsesOutput(body) {
    if (failed(body) || body.status !== 'completed' || body.incomplete_details) return nonFinal;
    if (!Array.isArray(body.output)) return unsupported;
    const tools = new Map();
    const parts = [];
    for (const item of body.output) {
        if (!item) return unsupported;
        if (item.status && item.status !== 'completed') return nonFinal;
        if (item.type === 'reasoning') continue;
        if (item.type === 'function_call') {
            addTool(tools, { id: item.call_id, name: item.name });
            if (!tools.has(item.call_id)) return unsupported;
            continue;
        }
        if (item.type !== 'message' || item.role !== 'assistant' || !Array.isArray(item.content)) return unsupported;
        // Coding clients may receive intermediate progress and a final answer
        // in the same response. Never publish progress as the answer.
        if (item.phase === 'commentary') continue;
        if (item.phase != null && item.phase !== 'final_answer') return unsupported;
        for (const block of item.content) {
            if (block?.type === 'refusal') return nonFinal;
            if (block?.type !== 'output_text' || typeof block.text !== 'string') return unsupported;
            parts.push(block.text);
        }
    }
    if (tools.size) return { status: 'toolSteps', tools: [...tools.values()] };
    return visibleReply(parts.join(''), body.usage);
}

// Prefer the terminal snapshot. For logs that omit it, reconstruct indexed
// text and completed items only. A function's arguments are never buffered.
function responsesStream(events) {
    const last = events.at(-1);
    let responseId;
    let sequence;
    let gap = false;
    for (const event of events) {
        if (failed(event) || ['response.failed', 'response.incomplete', 'response.cancelled'].includes(event?.type)) return nonFinal;
        if (typeof event?.type !== 'string' || !event.type.startsWith('response.')) return incomplete;
        if (event.type === 'response.completed' && event !== last) return incomplete;
        if (event.response?.id && responseId && event.response.id !== responseId) return incomplete;
        responseId ??= event.response?.id;
        if (event.sequence_number != null) {
            if (!validIndex(event.sequence_number)) return incomplete;
            if (sequence != null) {
                if (event.sequence_number <= sequence) return incomplete;
                if (event.sequence_number !== sequence + 1) gap = true;
            }
            sequence = event.sequence_number;
        }
    }
    if (last?.type !== 'response.completed') return incomplete;
    const snapshot = last.response;
    if (snapshot?.error || snapshot?.incomplete_details || (snapshot?.status && snapshot.status !== 'completed')) return nonFinal;
    if (snapshot?.output != null) return responsesOutput(snapshot);
    if (gap) return incomplete;
    return assembleItems(events, snapshot?.usage);
}

function assembleItems(events, usage) {
    const items = new Map();
    for (const event of events) {
        const type = event.type;
        if (['response.created', 'response.in_progress', 'response.completed', 'response.queued'].includes(type)) continue;
        if (type.startsWith('response.refusal.')) return nonFinal;
        const index = event.output_index;
        if (!validIndex(index)) return incomplete;
        const item = items.get(index) || { blocks: new Map() };
        if (item.done) return incomplete;
        const id = event.item_id ?? event.item?.id;
        if (id && item.id && item.id !== id) return incomplete;
        item.id ??= id;
        items.set(index, item);
        if (type === 'response.output_item.done') {
            if (!event.item || (item.kind && item.kind !== event.item.type)) return incomplete;
            item.done = event.item;
        } else if (type === 'response.output_item.added') {
            if (item.kind || !event.item?.type) return incomplete;
            item.kind = event.item.type;
            item.phase = event.item.phase;
            if (item.kind === 'message' && event.item.role !== 'assistant') return incomplete;
        } else if (type === 'response.output_text.delta' || type === 'response.output_text.done') {
            if (!validIndex(event.content_index) || (item.kind && item.kind !== 'message')) return incomplete;
            const block = item.blocks.get(event.content_index) || { parts: [] };
            if (block.text != null) return incomplete;
            if (type.endsWith('.done')) {
                if (typeof event.text !== 'string') return incomplete;
                block.text = event.text;
            } else {
                if (typeof event.delta !== 'string') return incomplete;
                block.parts.push(event.delta);
            }
            item.blocks.set(event.content_index, block);
        } else if (!/^response\.(content_part|function_call_arguments|reasoning(?:_summary)?_text)\./.test(type)) {
            return unsupported;
        }
    }
    const output = [];
    for (let i = 0; i < items.size; i++) {
        const item = items.get(i);
        if (!item) return incomplete;
        if (item.done) {
            output.push(item.done);
            continue;
        }
        if (!item.blocks.size) return incomplete;
        const content = [];
        for (let j = 0; j < item.blocks.size; j++) {
            const block = item.blocks.get(j);
            if (!block) return incomplete;
            content.push({ type: 'output_text', text: block.text ?? block.parts.join('') });
        }
        output.push({ type: 'message', role: 'assistant', phase: item.phase, content });
    }
    return responsesOutput({ status: 'completed', output, usage });
}

module.exports = { decodeOpenAI };
