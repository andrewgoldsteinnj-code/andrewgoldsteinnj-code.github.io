// Pure graph layout: where every box goes. No DOM, so it is testable in Node.
// Four columns, left to right: the agents, their MCP servers, the servers'
// tools, and the resources those tools touch.
export const BOX_W = 190;
export const BOX_H = 44;
const COL_GAP = 90;
const ROW_GAP = 18;
const PAD = 20;
const COLUMNS = ["agent", "server", "tool", "resource"];
function expiryText(expires) {
    return expires === "never" ? "never expires" : expires === "long" ? "long-lived" : "short-lived";
}
export function layout(cfg) {
    const creds = new Map(cfg.credentials.map((c) => [c.id, c]));
    const columns = {
        agent: cfg.agents.map((a) => ({ id: a.id, label: a.label, detail: "agent", column: "agent" })),
        server: cfg.servers.map((s) => {
            const c = s.credential ? creds.get(s.credential) : undefined;
            return {
                id: s.id,
                label: s.label,
                detail: c ? `${c.label} (${expiryText(c.expires)})` : `no credential, ${s.transport}`,
                column: "server",
            };
        }),
        tool: cfg.tools.map((t) => ({ id: t.id, label: t.label, detail: "tool", column: "tool" })),
        resource: cfg.resources.map((r) => ({
            id: r.id,
            label: r.label,
            detail: r.kind === "data" ? `${r.sensitivity} data` : r.kind === "external" ? "outside destination" : "untrusted source",
            column: "resource",
        })),
    };
    const tallest = Math.max(...COLUMNS.map((c) => columns[c].length), 1);
    const height = PAD * 2 + tallest * BOX_H + (tallest - 1) * ROW_GAP;
    const boxes = new Map();
    COLUMNS.forEach((col, ci) => {
        const items = columns[col];
        const used = items.length * BOX_H + Math.max(0, items.length - 1) * ROW_GAP;
        const top = (height - used) / 2; // centre each column vertically
        items.forEach((item, i) => {
            boxes.set(item.id, { ...item, x: PAD + ci * (BOX_W + COL_GAP), y: top + i * (BOX_H + ROW_GAP) });
        });
    });
    const links = [
        ...cfg.agents.flatMap((a) => a.servers.map((s) => [a.id, s])),
        ...cfg.tools.map((t) => [t.server, t.id]),
    ];
    return { width: PAD * 2 + COLUMNS.length * BOX_W + (COLUMNS.length - 1) * COL_GAP, height, boxes, links };
}
