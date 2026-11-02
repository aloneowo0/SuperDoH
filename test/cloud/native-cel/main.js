import { CelScalar, celEnv, isCelError, mapType, parse, plan } from "@bufbuild/cel";

const MAX_EXPRESSION = 1024;
const MAX_AST_NODES = 128;
const MAX_INPUT_NODES = 128;
const MAX_INPUT_DEPTH = 8;
const MAX_STRING_BYTES = 2048;
const MAX_KEY_BYTES = 64;
const MAX_INPUT_BYTES = 4096;
const MAX_PARSER_NESTING = 64;
const CACHE_CAPACITY = 16;
const DENIED_FIELDS = ["__proto__", "prototype", "constructor", "toString", "valueOf", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"];
const DEFAULT_ENV = celEnv({ variables: { input: mapType(CelScalar.STRING, CelScalar.DYN) } });
const planCache = new Map();
const nested = (depth) => depth === 0 ? 1 : { d: nested(depth - 1) };
const maxInput = () => {
  const input = Object.fromEntries(Array.from({ length: 126 }, (_, n) => [`k${n}`, false]));
  input.enabled = true;
  input.k0 = "";
  input.k1 = "";
  const remainingBytes = MAX_INPUT_BYTES - new TextEncoder().encode(JSON.stringify(input)).length;
  const firstLength = Math.min(MAX_STRING_BYTES, Math.floor(remainingBytes / 2));
  const secondLength = remainingBytes - firstLength;
  if (secondLength > MAX_STRING_BYTES) throw new Error("invalid generated max-input fixture");
  input.k0 = "a".repeat(firstLength);
  input.k1 = "b".repeat(secondLength);
  return input;
};
const MAX_AST_EXPRESSION = ["input.enabled == true", ...Array(62).fill("true")].join(" && ");
const FIXED_CASES = [
  { expression: "input.enabled == true", input: { enabled: true } },
  { expression: "input.count >= 3 && input.name == 'dns'", input: { count: 4, name: "dns" } },
  { expression: "has(input.enabled)", input: { enabled: true } },
  { expression: "has(input.absent)", input: {} },
  { expression: "input.enabled", input: { enabled: true } },
  { expression: "input.enabled == true", input: { enabled: false } },
  { expression: "size(input.name) == 3", input: { name: "dns" } },
  { expression: "input.name.matches('.*')", input: { name: "x" } },
  { expression: "input.items.exists(x, x > 0)", input: { items: [1, 2] } },
  { expression: "input.constructor", input: {} },
  { expression: "1 + 2", input: {} },
  { expression: "input.enabled && true", input: { enabled: 1 } },
  { expression: "input.value", input: { value: [1] } },
  { expression: "input.x == true", input: { x: "x".repeat(2049) } },
  { expression: "input.enabled == true".repeat(70), input: { enabled: true } },
  { expression: "input.toString", input: { toString: "spoof" } },
  { expression: "size(input.x) == 2048", input: { x: "x".repeat(2048) } },
  { expression: `has(input.${"a".repeat(64)})`, input: { ["a".repeat(64)]: true } },
  { expression: `has(input.${"a".repeat(65)})`, input: { ["a".repeat(65)]: true } },
  { expression: "input.k126 == 1", input: Object.fromEntries(Array.from({ length: 127 }, (_, n) => [`k${n}`, n === 126 ? 1 : 0])) },
  { expression: "input.k127 == 1", input: Object.fromEntries(Array.from({ length: 128 }, (_, n) => [`k${n}`, n === 127 ? 1 : 0])) },
  { expression: "size(input.a) == 2033", input: { a: "a".repeat(2033), b: "b".repeat(2048) } },
  { expression: "size(input.a) == 2034", input: { a: "a".repeat(2034), b: "b".repeat(2048) } },
  { expression: "input.d.d.d.d.d.d.d.d == 1", input: nested(8) },
  { expression: "input.d.d.d.d.d.d.d.d == 1", input: nested(9) },
  { expression: MAX_AST_EXPRESSION, input: maxInput() },
  { expression: Array(65).fill("true").join(" && "), input: {} },
  { expression: "input.enabled == true" + " ".repeat(1003), input: { enabled: true } },
  { expression: "input.enabled == true" + " ".repeat(1004), input: { enabled: true } },
  { expression: "(".repeat(64) + "true" + ")".repeat(64), input: {} },
  { expression: "(".repeat(65) + "true" + ")".repeat(65), input: {} },
  ...Array.from({ length: 20 }, (_, n) => ({ expression: `input.n == ${n}`, input: { n } })),
];

function checkAst(expr, budget = { nodes: 0 }) {
  if (!expr || ++budget.nodes > MAX_AST_NODES) throw new Error("AST node limit");
  const kind = expr.exprKind?.case;
  if (kind === "constExpr") return;
  if (kind === "identExpr") {
    if (expr.exprKind.value.name !== "input") throw new Error("identifier denied");
    return;
  }
  if (kind === "selectExpr") {
    const { operand, field, testOnly } = expr.exprKind.value;
    if (DENIED_FIELDS.includes(field)) throw new Error("property denied");
    checkAst(operand, budget);
    return;
  }
  if (kind === "callExpr") {
    const { function: fn, args, target } = expr.exprKind.value;
    if (target || !["_&&_", "_||_", "!_", "_==_", "_!=_", "_<_", "_<=_", "_>_", "_>=_", "size"].includes(fn)) {
      throw new Error("operator denied");
    }
    for (const arg of args) checkAst(arg, budget);
    return;
  }
  throw new Error(`expression kind denied: ${kind}`);
}

function checkSourceBounds(source) {
  const delimiters = [];
  let quote = "";
  let escaped = false;
  let notOperators = 0;
  for (const char of source) {
    if (quote) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === quote) quote = "";
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === "!") {
      if (++notOperators > MAX_PARSER_NESTING) throw new Error("parser unary nesting limit");
    } else if (!/\s/.test(char) && char !== "=") {
      notOperators = 0;
    }
    if (char === "(" || char === "[" || char === "{") {
      if (delimiters.push(char) > MAX_PARSER_NESTING) throw new Error("parser nesting limit");
    } else if (char === ")" || char === "]" || char === "}") {
      delimiters.pop();
    }
  }
}

function safeInput(value, depth = 0, counter = { nodes: 0 }) {
  if (++counter.nodes > MAX_INPUT_NODES || depth > MAX_INPUT_DEPTH) throw new Error("input limit");
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    if (typeof value === "string" && new TextEncoder().encode(value).length > MAX_STRING_BYTES) throw new Error("string limit");
    return value;
  }
  if (Array.isArray(value)) throw new Error("lists denied");
  if (typeof value !== "object") throw new Error("input type denied");
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (new TextEncoder().encode(key).length > MAX_KEY_BYTES) throw new Error("key limit");
    if (DENIED_FIELDS.includes(key)) throw new Error("property denied");
    out[key] = safeInput(item, depth + 1, counter);
  }
  return out;
}

function boundedInput(input) {
  if (new TextEncoder().encode(JSON.stringify(input)).length > MAX_INPUT_BYTES) throw new Error("input byte limit");
  return safeInput(input);
}

function getPlan(source) {
  if (typeof source !== "string" || source.length === 0 || source.length > MAX_EXPRESSION) throw new Error("expression size limit");
  let compiled = planCache.get(source);
  if (compiled) {
    planCache.delete(source);
    planCache.set(source, compiled);
    return compiled;
  }
  checkSourceBounds(source);
  const parsed = parse(source);
  checkAst(parsed.expr);
  compiled = plan(DEFAULT_ENV, parsed);
  if (planCache.size >= CACHE_CAPACITY) planCache.delete(planCache.keys().next().value);
  planCache.set(source, compiled);
  return compiled;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/health") return new Response("not found", { status: 404 });
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
    if (request.headers.get("authorization") !== `Bearer ${env.GATE_SECRET}`) return new Response("unauthorized", { status: 401 });
    if (Date.now() > Number(env.EXPIRES_AT)) return new Response("expired", { status: 410 });
    const count = Number(request.headers.get("x-gate-request-number"));
    if (!Number.isSafeInteger(count) || count < 1 || count > Number(env.REQUEST_LIMIT) || count > 200) return new Response("request budget", { status: 429 });
    try {
      const results = [];
      for (const item of FIXED_CASES) {
        try {
          const result = getPlan(item.expression)({ input: boundedInput(item.input) });
          if (isCelError(result)) results.push({ error: result.message });
          else if (typeof result !== "boolean") results.push({ error: "condition must return bool" });
          else results.push({ value: result });
        } catch (error) {
          results.push({ error: error instanceof Error ? error.message : "evaluation failure" });
        }
      }
      return Response.json({ results, cacheSize: planCache.size, cacheKeys: [...planCache.keys()] });
    } catch (error) {
      return Response.json({ error: error instanceof Error ? error.message : "evaluation failure" }, { status: 400 });
    }
  },
};
