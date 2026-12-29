// Only safe identifiers can become an inventory path or a delivery ID.
// Never copy arguments, command text or partial JSON into a tool request.
function addTool(tools, block) {
    const id = block?.toolUseId ?? block?.id;
    const name = block?.name;
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(id)) return;
    if (typeof name !== 'string' || !/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(name)) return;
    if (!tools.has(id)) tools.set(id, { id, name });
}

module.exports = { addTool };
