/**
 * Bedrock can log an assembled message or a sequence of provider events for the
 * same operation. Decode the body itself. Never stringify an unknown block:
 * reasoning, signatures and tool arguments can all be present alongside text.
 */
// v4.6 read only the first nonempty text block of an assembled Converse
// message. Keep this separate from Claude's strings and multi-block text.
function extractTextFromContent(content) {
    if (!Array.isArray(content)) return '';
    return content.find(b => typeof b?.text === 'string' && b.text)?.text || '';
}

function extractVisibleText(content) {
    if (typeof content === 'string') return content;
    if (!Array.isArray(content)) return '';
    return content
        .filter(b => b && (!b.type || b.type === 'text') && typeof b.text === 'string')
        .map(b => b.text).join('');
}

// Keep only identifiers from the current assistant output. Never copy the tool
// input or partial_json fragments into inventory, and never use a supplied name
// as a path unless it is a single safe segment.
function addTool(tools, block) {
    const id = block?.toolUseId ?? block?.id;
    const name = block?.name;
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(id)) return;
    if (typeof name !== 'string' || !/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(name)) return;
    if (!tools.has(id)) tools.set(id, { id, name });
}

function classify(text, reason, hasTool, tools) {
    if (reason === 'tool_use' || hasTool) {
        // A cut-off tool block (e.g. max_tokens) is not a completed request.
        return { status: 'toolSteps', text, tools: reason === 'tool_use' ? [...tools.values()] : [] };
    }
    if (reason && reason !== 'end_turn' && reason !== 'stop_sequence') {
        return { status: 'nonFinalResponses' };
    }
    return text.trim() ? { status: 'complete', text } : { status: 'emptyResponses' };
}

function decodeModelOutput(body) {
    if (body == null) return { status: 'missingOutput' };
    if (Array.isArray(body)) return decodeStream(body);
    const message = body.output?.message ?? body;
    if (message.role !== 'assistant') return { status: 'unsupportedFormats' };
    const blocks = message.content;
    const tools = new Map();
    let hasTool = false;
    if (Array.isArray(blocks)) {
        for (const block of blocks) {
            if (!block?.toolUse && block?.type !== 'tool_use') continue;
            hasTool = true;
            addTool(tools, block.toolUse ?? block);
        }
    }
    const reason = body.stopReason ?? body.stop_reason;
    // An operation named ConverseStream can still have an assembled output.
    // v4.6 did not gate its text on stopReason, even alongside a tool request.
    if (body.output?.message) {
        const text = extractTextFromContent(blocks);
        if (text) {
            const response = { status: 'complete', text, assembled: true };
            if (reason === 'tool_use' || hasTool) response.tools = reason === 'tool_use' ? [...tools.values()] : [];
            return response;
        }
        return classify('', reason, hasTool, tools);
    }
    return classify(extractVisibleText(blocks), reason, hasTool, tools);
}

// Both protocols send ordered, indexed blocks. Converse text blocks can start
// with a delta. Claude always sends a block start, even for an empty text block.
function decodeStream(events) {
    const incomplete = { status: 'incompleteStreams' };
    const unsupported = { status: 'unsupportedFormats' };
    const startIndex = events.findIndex(e => e?.type !== 'ping');
    const first = events[startIndex];
    const claude = first?.type === 'message_start';
    if (!claude && !first?.messageStart) return unsupported;
    if ((claude ? first.message?.role : first.messageStart.role) !== 'assistant') return incomplete;

    let active = null;
    let nextIndex = 0;
    let hasTool = false;
    const tools = new Map();
    let reason;
    let stopped = false;
    const text = [];
    for (let i = startIndex + 1; i < events.length; i++) {
        const event = events[i];
        if (claude && event?.type === 'ping') continue;
        if (!event || event.type === 'error' || event.modelStreamErrorException) return incomplete;
        if (!claude && event.metadata) continue;
        if (stopped) return incomplete;

        if (claude && event.type === 'message_delta') {
            if (active || reason) return incomplete;
            reason = event.delta?.stop_reason;
            continue;
        }
        if (claude ? event.type === 'message_stop' : event.messageStop) {
            if (active) return incomplete;
            if (!claude) reason = event.messageStop.stopReason;
            stopped = true;
            continue;
        }
        if (reason) return incomplete;

        const start = claude ? event.type === 'content_block_start' : event.contentBlockStart;
        const delta = claude ? event.type === 'content_block_delta' : event.contentBlockDelta;
        const stop = claude ? event.type === 'content_block_stop' : event.contentBlockStop;
        if (!start && !delta && !stop) return unsupported;
        const block = claude ? event : start || delta || stop;
        if ((claude ? block.index : block.contentBlockIndex) !== nextIndex) return incomplete;

        if (start) {
            if (active) return incomplete;
            const initial = claude ? block.content_block : block.start;
            if (!initial) return incomplete;
            if (claude) active = initial.type;
            else if (initial.toolUse) active = 'tool_use';
            else if (!Object.keys(initial).length || typeof initial.text === 'string') active = 'text';
            else return unsupported;
            if (active === 'tool_use') {
                hasTool = true;
                addTool(tools, claude ? initial : initial.toolUse);
            } else if (active === 'text') {
                if (initial.text != null && typeof initial.text !== 'string') return unsupported;
                text.push(initial.text || '');
            } else if (active !== 'thinking' && active !== 'redacted_thinking') return unsupported;
        } else if (delta) {
            const part = block.delta;
            if (!part || (claude && !active)) return incomplete;
            if (!active) active = part.reasoningContent ? 'reasoning' : 'text';
            if (active === 'text' && (!claude || part.type === 'text_delta') && typeof part.text === 'string') {
                text.push(part.text);
            } else if (active === 'text' && !part.reasoningContent && !part.citation && part.type !== 'citations_delta') {
                return unsupported;
            }
        } else {
            if (!active) return incomplete;
            active = null;
            nextIndex++;
        }
    }
    if (!stopped || !reason) return incomplete;
    return classify(text.join(''), reason, hasTool, tools);
}

module.exports = { decodeModelOutput, extractTextFromContent, extractVisibleText };
