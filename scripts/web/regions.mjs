// Generated regions in the static pages of rational-process-web. A region is the text between a begin and an end
// marker; scripts/web-sync.mjs rewrites only that text, so everything else in a page stays hand-written.
//
//   HTML:  <!-- generated:NAME (note) -->  ...  <!-- /generated:NAME -->
//   CSS:   /* generated:NAME (note) */     ...  /* /generated:NAME */
//
// Pure string functions, no I/O.

const MARKERS = [
  { open: "<!--", close: "-->" },
  { open: "/*", close: "*/" },
];

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function locate(text, name) {
  const found = [];
  for (const { open, close } of MARKERS) {
    const o = escapeRe(open);
    const c = escapeRe(close);
    const re = new RegExp(`([ \\t]*)${o} generated:${escapeRe(name)}(?= )[^\\n]*?${c}[^\\n]*\\n([\\s\\S]*?)[ \\t]*${o} /generated:${escapeRe(name)} ${c}`, "g");
    for (const m of text.matchAll(re)) found.push({ m, open, close });
  }
  if (found.length !== 1) throw new Error(`expected exactly one generated region "${name}", found ${found.length}`);
  const { m, open, close } = found[0];
  return { start: m.index, end: m.index + m[0].length, indent: m[1], body: m[2], open, close };
}

/** Names of all generated regions in a page, in order of appearance. */
export function regionNames(text) {
  const names = [];
  for (const { open } of MARKERS) {
    for (const m of text.matchAll(new RegExp(`${escapeRe(open)} generated:([a-z0-9-]+)(?= )`, "g"))) names.push({ name: m[1], at: m.index });
  }
  return names.sort((a, b) => a.at - b.at).map((n) => n.name);
}

/** The current text of a region, without its markers. */
export function readRegion(text, name) {
  return locate(text, name).body;
}

/**
 * Replaces the text of a region. `body` is written with the indentation of the begin marker; `note` is the
 * hint kept in the begin marker (where the content comes from and how to regenerate it).
 */
export function replaceRegion(text, name, body, note) {
  const r = locate(text, name);
  const lines = body.replace(/\n+$/, "").split("\n").map((l) => (l ? r.indent + l : l));
  const begin = `${r.indent}${r.open} generated:${name} (${note}) ${r.close}`;
  const end = `${r.indent}${r.open} /generated:${name} ${r.close}`;
  return text.slice(0, r.start) + [begin, ...lines, end].join("\n") + text.slice(r.end);
}
