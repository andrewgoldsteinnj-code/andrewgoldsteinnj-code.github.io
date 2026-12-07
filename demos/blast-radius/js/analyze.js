// Pure analysis: no DOM, no network. Everything here is covered by tests/.
/**
 * Points per rule. Kept in one place so the page can show where every point
 * came from. The weights are judgment calls, documented in DECISIONS.md (D3, D9).
 */
export const POINTS = {
    TRIFECTA: 40,
    UNTRUSTED_TO_EGRESS: 10,
    UNTRUSTED_INPUT: 5,
    CHAINED_INPUT: 5,
    PRIVATE_READ: 5,
    PRIVATE_WRITE: 5,
    INTERNAL_READ: 2,
    EGRESS: 5,
    CREDENTIAL_NEVER_EXPIRES: 10,
    CREDENTIAL_LONG_LIVED: 5,
};
/** When two legs need the same number of cuts, suggest them in this order (DECISIONS.md D4). */
const LEG_ORDER = ["egress", "untrusted_input", "private_data"];
export const LEG_LABEL = {
    untrusted_input: "untrusted input",
    private_data: "private data",
    egress: "a way to send data out",
};
export function edgeKey(e) {
    return `${e.tool}\u0000${e.mode}\u0000${e.resource}`;
}
function directLeg(edge, res) {
    if (edge.mode === "read" && res.kind === "untrusted_source")
        return "untrusted_input";
    if (edge.mode === "read" && res.kind === "data" && res.sensitivity === "private")
        return "private_data";
    if (edge.mode === "write" && res.kind === "external")
        return "egress";
    return null;
}
export function edgesOf(cfg) {
    const out = [];
    for (const t of cfg.tools) {
        for (const r of t.reads)
            out.push({ tool: t.id, resource: r, mode: "read" });
        for (const w of t.writes)
            out.push({ tool: t.id, resource: w, mode: "write" });
    }
    return out;
}
function uniq(xs) {
    return [...new Set(xs)];
}
function uniqEdges(xs) {
    const seen = new Map();
    for (const e of xs)
        if (!seen.has(edgeKey(e)))
            seen.set(edgeKey(e), e);
    return [...seen.values()];
}
function plural(n, one, many) {
    return `${n} ${n === 1 ? one : many}`;
}
export function bandOf(score) {
    if (score >= 75)
        return "critical";
    if (score >= 50)
        return "high";
    if (score >= 25)
        return "medium";
    return "low";
}
/**
 * Which agents planted text can reach, and through which stores. An agent is
 * exposed if it reads an untrusted source, or reads a data store that a
 * different exposed agent can write. Repeats until nothing changes, so chains
 * of any length are found. Removing permissions can only shrink the result,
 * which is why a cut never creates a new trifecta.
 */
function propagate(cfg, agentEdges, resources) {
    const exposed = new Set();
    for (const a of cfg.agents) {
        if (agentEdges.get(a.id).some((e) => e.mode === "read" && resources.get(e.resource).kind === "untrusted_source")) {
            exposed.add(a.id);
        }
    }
    const writers = new Map(); // data store -> agents that can write it
    for (const a of cfg.agents) {
        for (const e of agentEdges.get(a.id)) {
            if (e.mode !== "write" || resources.get(e.resource).kind !== "data")
                continue;
            if (!writers.has(e.resource))
                writers.set(e.resource, new Set());
            writers.get(e.resource).add(a.id);
        }
    }
    const taintedBy = (store, reader) => [...(writers.get(store) ?? [])].some((w) => w !== reader && exposed.has(w));
    let changed = true;
    while (changed) {
        changed = false;
        for (const a of cfg.agents) {
            if (exposed.has(a.id))
                continue;
            if (agentEdges.get(a.id).some((e) => e.mode === "read" && taintedBy(e.resource, a.id))) {
                exposed.add(a.id);
                changed = true;
            }
        }
    }
    const taintedReads = new Map();
    for (const a of cfg.agents) {
        taintedReads.set(a.id, uniq(agentEdges.get(a.id).filter((e) => e.mode === "read" && taintedBy(e.resource, a.id)).map((e) => e.resource)));
    }
    return { exposed, taintedReads };
}
export function analyze(cfg) {
    const resources = new Map(cfg.resources.map((r) => [r.id, r]));
    const edges = edgesOf(cfg);
    const toolServer = new Map(cfg.tools.map((t) => [t.id, t.server]));
    const agentEdges = new Map();
    for (const a of cfg.agents) {
        const servers = new Set(a.servers);
        agentEdges.set(a.id, edges.filter((e) => servers.has(toolServer.get(e.tool))));
    }
    const { taintedReads } = propagate(cfg, agentEdges, resources);
    const agents = cfg.agents.map((a) => {
        const mine = agentEdges.get(a.id);
        const viaChain = new Set(taintedReads.get(a.id));
        const legs = { untrusted_input: [], private_data: [], egress: [] };
        for (const e of mine) {
            const res = resources.get(e.resource);
            const leg = directLeg(e, res);
            if (leg)
                legs[leg].push(e);
            // A store another exposed agent writes is untrusted input for this one, whatever its sensitivity.
            if (e.mode === "read" && viaChain.has(e.resource))
                legs.untrusted_input.push(e);
        }
        const trifecta = legs.untrusted_input.length > 0 && legs.private_data.length > 0 && legs.egress.length > 0;
        return { agent: a.id, edges: mine, legs, trifecta, taintedReads: [...viaChain] };
    });
    const allLegs = {
        untrusted_input: uniqEdges(agents.flatMap((a) => a.legs.untrusted_input)),
        private_data: uniqEdges(agents.flatMap((a) => a.legs.private_data)),
        egress: uniqEdges(agents.flatMap((a) => a.legs.egress)),
    };
    const tainted = uniq(agents.flatMap((a) => a.taintedReads));
    const withTrifecta = agents.filter((a) => a.trifecta);
    const trifecta = withTrifecta.length > 0;
    const label = new Map(cfg.agents.map((a) => [a.id, a.label]));
    const several = cfg.agents.length > 1;
    const findings = [];
    if (trifecta) {
        const chained = withTrifecta.some((a) => a.taintedReads.length > 0);
        const who = several ? ` (${withTrifecta.map((a) => label.get(a.agent)).join(", ")})` : "";
        findings.push({
            rule: "TRIFECTA",
            points: POINTS.TRIFECTA,
            message: `Lethal trifecta${who}: ${several ? "an agent" : "this agent"} reads untrusted input` +
                `${chained ? " (some of it passed on by another agent)" : ""}, can read private data and can send data out. ` +
                "Text planted in the untrusted input can tell it to send the private data out.",
            subjects: uniq(withTrifecta.flatMap((a) => [...a.legs.untrusted_input, ...a.legs.private_data, ...a.legs.egress]).map((e) => e.tool)),
        });
    }
    else {
        const risky = agents.filter((a) => a.legs.untrusted_input.length > 0 && a.legs.egress.length > 0);
        if (risky.length > 0) {
            findings.push({
                rule: "UNTRUSTED_TO_EGRESS",
                points: POINTS.UNTRUSTED_TO_EGRESS,
                message: `Untrusted input and a way out, without private data${several ? ` (${risky.map((a) => label.get(a.agent)).join(", ")})` : ""}: ` +
                    "planted text can make the agent send things out in your name, or leak whatever internal data it can read.",
                subjects: uniq(risky.flatMap((a) => [...a.legs.untrusted_input, ...a.legs.egress]).map((e) => e.tool)),
            });
        }
    }
    const perResource = (rule, ids, text) => {
        const unique = uniq(ids);
        if (unique.length === 0)
            return;
        findings.push({ rule, points: POINTS[rule] * unique.length, message: text(unique.length), subjects: unique });
    };
    const isUntrusted = (e) => e.mode === "read" && resources.get(e.resource).kind === "untrusted_source";
    const isPrivateRead = (e) => e.mode === "read" && resources.get(e.resource).sensitivity === "private";
    const isEgress = (e) => e.mode === "write" && resources.get(e.resource).kind === "external";
    perResource("UNTRUSTED_INPUT", edges.filter(isUntrusted).map((e) => e.resource), (n) => `Reads ${plural(n, "untrusted source", "untrusted sources")}.`);
    perResource("CHAINED_INPUT", tainted, (n) => `${plural(n, "data store carries", "data stores carry")} untrusted text from one agent to another: ` +
        "an agent that reads untrusted input can write it, and a different agent reads it.");
    perResource("PRIVATE_READ", edges.filter(isPrivateRead).map((e) => e.resource), (n) => `Can read ${plural(n, "private data store", "private data stores")}.`);
    perResource("PRIVATE_WRITE", edges.filter((e) => e.mode === "write" && resources.get(e.resource).sensitivity === "private").map((e) => e.resource), (n) => `Can change or delete ${plural(n, "private data store", "private data stores")}.`);
    perResource("INTERNAL_READ", edges.filter((e) => e.mode === "read" && resources.get(e.resource).sensitivity === "internal").map((e) => e.resource), (n) => `Can read ${plural(n, "internal data store", "internal data stores")}.`);
    perResource("EGRESS", edges.filter(isEgress).map((e) => e.resource), (n) => `Can send data to ${plural(n, "outside destination", "outside destinations")}.`);
    // Only credentials a connected server actually uses count.
    const used = uniq(cfg.servers.flatMap((s) => (s.credential ? [s.credential] : [])));
    const creds = cfg.credentials.filter((c) => used.includes(c.id));
    perResource("CREDENTIAL_NEVER_EXPIRES", creds.filter((c) => c.expires === "never").map((c) => c.id), (n) => `${plural(n, "credential never expires", "credentials never expire")}: a leaked copy works until someone revokes it.`);
    perResource("CREDENTIAL_LONG_LIVED", creds.filter((c) => c.expires === "long").map((c) => c.id), (n) => `${plural(n, "credential lives", "credentials live")} for days or longer.`);
    const score = Math.min(100, findings.reduce((sum, f) => sum + f.points, 0));
    // One option per leg: that leg's permissions in every agent that has all three.
    const cuts = trifecta
        ? LEG_ORDER.map((leg) => ({ leg, edges: uniqEdges(withTrifecta.flatMap((a) => a.legs[leg])) }))
            .sort((a, b) => a.edges.length - b.edges.length)
        : [];
    return {
        edges,
        legs: allLegs,
        trifecta,
        agents,
        tainted,
        findings,
        score,
        band: bandOf(score),
        cuts,
        reachable: uniq(edges.map((e) => e.resource)), // every server belongs to an agent (model.ts)
    };
}
/** A copy of the config with the given permissions removed. The input is not changed. */
export function applyCut(cfg, remove) {
    const gone = new Set(remove.map(edgeKey));
    const keep = (tool, mode) => (resource) => !gone.has(edgeKey({ tool, mode, resource }));
    return {
        ...cfg,
        tools: cfg.tools.map((t) => ({
            ...t,
            reads: t.reads.filter(keep(t.id, "read")),
            writes: t.writes.filter(keep(t.id, "write")),
        })),
    };
}
