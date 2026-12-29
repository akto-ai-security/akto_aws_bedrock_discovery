const { addTool } = require('./toolRequest');

function inputText(value, type) {
    if (typeof value === 'string') return value;
    if (!Array.isArray(value)) return '';
    return value.filter(part => part?.type === type && typeof part.text === 'string')
        .map(part => part.text).join('');
}

// Only look inside the current request. A previous_response_id is not a
// question, and a tool output is not a user message.
function openAiTurn(input, format) {
    const responses = format === 'responses';
    const items = responses ? input?.input : input?.messages;
    if (responses && typeof items === 'string') return { question: items, turns: 1 };
    if (!Array.isArray(items)) {
        return responses && input?.previous_response_id ? { question: '', turns: 0 } : null;
    }
    const from = items.findLastIndex(item => item?.role === 'user');
    if (from < 0) return { question: '', turns: items.length };
    const type = responses ? 'input_text' : 'text';
    const question = inputText(items[from].content, type);
    const tools = new Map();
    const results = new Map();
    for (let i = from + 1; i < items.length; i++) {
        const item = items[i];
        if (responses && item?.type === 'function_call') {
            addTool(tools, { id: item.call_id, name: item.name });
        } else if (!responses && item?.role === 'assistant' && Array.isArray(item.tool_calls)) {
            for (const call of item.tool_calls) {
                if (call?.type === 'function') addTool(tools, { id: call.id, name: call.function?.name });
            }
        } else if (responses ? item?.type === 'function_call_output' : item?.role === 'tool') {
            const id = responses ? item.call_id : item.tool_call_id;
            if (tools.has(id) && !results.has(id)) {
                results.set(id, inputText(responses ? item.output : item.content, type));
            }
        }
    }
    return { question, turns: items.length, tools: [...tools.values()], results };
}

module.exports = { openAiTurn };
