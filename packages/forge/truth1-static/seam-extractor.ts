/**
 * Cross-boundary seam extractor (Truth 1) with a dynamic/unextracted seam oracle.
 * Unextractable seams (computed routes, dynamic env keys, dlopen, reflection/binding macros)
 * raise `SEAM_COVERAGE_INCOMPLETE`, mapping to BLOCK in the receipt truth table.
 */
import { isCFamilyPath, lexLangFor, rawStringModesFor, splicePhase12, stripCommentsAndStrings } from "./closure-hash.ts";

export type SeamKind =
  | "OPENAPI" | "PROTOBUF" | "GRAPHQL" | "SQL_DDL" | "C_FFI"
  | "JSON_SCHEMA" | "HTTP_SSE" | "POSTGREST" | "AWS_EVENTBRIDGE_DDB_KV" | "ENV_VAR"
  | "HTTP_ROUTE" | "GRPC_TRPC" | "QUEUE_KAFKA_SQS" | "WORKFLOW_TEMPORAL" | "REDIS_CACHE_KEY" | "ORM_PRISMA_DRIZZLE" | "K8S_MANIFEST" | "SQL_MIGRATION" | "CUSTOM";

export const ALL_SEAM_KINDS: readonly SeamKind[] = [
  "OPENAPI", "PROTOBUF", "GRAPHQL", "SQL_DDL", "C_FFI",
  "JSON_SCHEMA", "HTTP_SSE", "POSTGREST", "AWS_EVENTBRIDGE_DDB_KV", "ENV_VAR",
];
export const UNIVERSAL_SEAM_KINDS: readonly SeamKind[] = ["HTTP_ROUTE", "GRPC_TRPC", "QUEUE_KAFKA_SQS", "WORKFLOW_TEMPORAL", "REDIS_CACHE_KEY", "ORM_PRISMA_DRIZZLE", "K8S_MANIFEST", "SQL_MIGRATION", "CUSTOM"];

export type DynamicReason =
  | "COMPUTED_ROUTE" | "DYNAMIC_TEMPLATE_URL" | "DYNAMIC_ENV_KEY"
  | "DLOPEN" | "REFLECTION_MACRO" | "MACRO_CONSTRUCTED_BINDING";

export interface SourceFile { path: string; content: string; }
export interface Seam { kind: SeamKind; file: string; line: number; evidence: string; name?: string; precision_tier: "SCHEMA_VERIFIED" | "LEXICAL_CANDIDATE"; }
export interface DynamicSeam { reason: DynamicReason; file: string; line: number; evidence: string; }
export interface SeamExtraction { seams: Seam[]; dynamic: DynamicSeam[]; kinds_found: SeamKind[]; receipt_state: "SEAM_COVERAGE_INCOMPLETE" | null; }

const isCodeFile = (p: string) =>
  /\.(c|cc|cpp|cxx|c\+\+|cp|cppm|ccm|cxxm|ixx|tpp|tcc|txx|cu|cuh|hip|metal|cl|mpp|ii|S|m|mm|h|hh|hpp|hxx|h\+\+|hp|ipp|inl|inc|def|js|jsx|mjs|cjs|ts|tsx|mts|cts|py|java|go|rs|cs|sh|rb|php|kt|swift)$/i.test(p);

export interface Rule { kind: SeamKind; re: RegExp; paths?: RegExp; name?: number; tier?: Seam["precision_tier"]; }
const HTTP_VERBS = "get|post|put|delete|patch|head|options|all";
const RULES: Rule[] = [
  { kind: "OPENAPI", re: /^\s*["']?(openapi|swagger)["']?\s*:\s*["']?\d/, paths: /\.(ya?ml|json)$/i, tier: "SCHEMA_VERIFIED" },
  { kind: "PROTOBUF", re: /^\s*(syntax\s*=\s*["']proto[23]["']|service\s+(\w+)\s*\{|rpc\s+(\w+)\s*\()/, paths: /\.proto$/i, name: 2, tier: "SCHEMA_VERIFIED" },
  { kind: "GRAPHQL", re: /^\s*(type\s+(Query|Mutation|Subscription)\b|schema\s*\{|extend\s+type\s+\w+)/, paths: /\.(graphql|gql|graphqls)$/i, tier: "SCHEMA_VERIFIED" },
  { kind: "GRAPHQL", re: /\bgql\s*`|\bbuildSchema\s*\(|\bmakeExecutableSchema\s*\(/, tier: "LEXICAL_CANDIDATE" },
  { kind: "SQL_DDL", re: /\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(TABLE|INDEX|VIEW|TYPE|SCHEMA|POLICY|FUNCTION)\b\s*(IF\s+(NOT\s+)?EXISTS\s+)?([\w."]+)?/i, paths: /\.(sql|ddl)$/i, name: 6, tier: "SCHEMA_VERIFIED" },
  { kind: "C_FFI", re: /\bextern\s+"C"/, tier: "LEXICAL_CANDIDATE" },
  { kind: "C_FFI", re: /\b(PYBIND11_MODULE|pybind11::|NAPI_MODULE(_INIT)?|NAPI_METHOD)\b/, tier: "LEXICAL_CANDIDATE" },
  { kind: "C_FFI", re: /\bnapi_(create_function|define_properties|module_register|get_cb_info|create_\w+)\b/, tier: "LEXICAL_CANDIDATE" },
  { kind: "JSON_SCHEMA", re: /["']\$schema["']\s*:\s*["'][^"'\n]{0,200}json-schema\.org[^"'\n]{0,200}["']/, tier: "SCHEMA_VERIFIED" },
  { kind: "HTTP_SSE", re: new RegExp(`\\b(?:app|router|server|api|svr)\\s*\\.\\s*(?:${HTTP_VERBS})\\s*\\(\\s*["'\`]([^"'\`]+)["'\`]`, "i"), name: 1, tier: "LEXICAL_CANDIDATE" },
  { kind: "HTTP_SSE", re: /\b(?:CROW_ROUTE|CROW_BP_ROUTE)\s*\(\s*\w+\s*,\s*"([^"]+)"/, name: 1, tier: "LEXICAL_CANDIDATE" },
  { kind: "HTTP_SSE", re: /\b(?:http|https)\.createServer\s*\(|\bBun\.serve\s*\(/, tier: "LEXICAL_CANDIDATE" },
  { kind: "HTTP_SSE", re: /text\/event-stream/, tier: "LEXICAL_CANDIDATE" },
  { kind: "POSTGREST", re: /\/rest\/v1\/([\w-]+)?|\bpostgrest\b|\bPGRST\d+\b|Prefer\s*:\s*return=/i, name: 1, tier: "LEXICAL_CANDIDATE" },
  { kind: "AWS_EVENTBRIDGE_DDB_KV", re: /\b(EventBridgeClient|PutEventsCommand|DynamoDBClient|DynamoDBDocumentClient|PutItemCommand|GetItemCommand|UpdateItemCommand|QueryCommand|aws_cloudwatch_event_rule|@aws-sdk\/client-(dynamodb|eventbridge))\b/, tier: "LEXICAL_CANDIDATE" },
  { kind: "AWS_EVENTBRIDGE_DDB_KV", re: /@aws-sdk\/client-(dynamodb|eventbridge)|\bevents\.putEvents\b|\bKVNamespace\b/, tier: "LEXICAL_CANDIDATE" },
  { kind: "ENV_VAR", re: /\bprocess\.env\.([A-Za-z_]\w*)|\bprocess\.env\[\s*["']([^"']+)["']\s*\]|\b(?:std::)?getenv\s*\(\s*"([^"]+)"\s*\)|\bBun\.env\.([A-Za-z_]\w*)|\bimport\.meta\.env\.([A-Za-z_]\w*)/, tier: "LEXICAL_CANDIDATE" },
];

/** Declarative universal ecosystem seams: [kind, regex, optional path filter, optional name capture group]. */
const UNIVERSAL_SEAMS: ReadonlyArray<readonly [SeamKind, RegExp, RegExp?, number?]> = [
  ["HTTP_ROUTE", /@(?:Get|Post|Put|Delete|Patch)Mapping\s*\(\s*"([^"]*)"|@(?:app|router|bp)\.(?:route|get|post|put|delete)\s*\(\s*["']([^"']+)["']|\bhttp\.HandleFunc\s*\(\s*"([^"]+)"|\b(?:r|mux|e|g)\.(?:GET|POST|PUT|DELETE|PATCH)\s*\(\s*"([^"]+)"/, undefined, 1],
  ["GRPC_TRPC", /\b(?:grpc\.(?:Server|NewServer)|NewServer\s*\(\s*grpc|initTRPC|createTRPCRouter|trpc\.router|Register\w+Server)\b/],
  ["QUEUE_KAFKA_SQS", /\b(?:new\s+Kafka|kafkajs|KafkaProducer|KafkaConsumer|SendMessageCommand|ReceiveMessageCommand|SQSClient|sarama\.New\w+|amqplib|channel\.(?:publish|consume|sendToQueue))\b/],
  ["WORKFLOW_TEMPORAL", /(?:@temporalio\/\w+|\bproxyActivities\b|\bworkflow\.ExecuteActivity\b|\bdefineSignal\b|\btemporalio\.(?:workflow|activity)\b|@workflow\.defn\b|@activity\.defn\b)/],
  ["REDIS_CACHE_KEY", /\b(?:redis|cache|client|ioredis)\s*\.\s*(?:get|set|setex|del|hget|hset|incr|expire)\s*\(\s*["'`]([^"'`]+)["'`]/i, undefined, 1],
  ["ORM_PRISMA_DRIZZLE", /\b(?:new\s+PrismaClient|prisma\.\w+\.(?:find\w+|create\w*|update\w*|delete\w*)|pgTable|sqliteTable|mysqlTable|drizzle)\s*[(\w]/],
  ["ORM_PRISMA_DRIZZLE", /^\s*(?:model|datasource|generator)\s+(\w+)\s*\{/, /\.prisma$/i, 1],
  ["K8S_MANIFEST", /^\s*kind\s*:\s*(Deployment|Service|StatefulSet|DaemonSet|Ingress|ConfigMap|CronJob|Job|NetworkPolicy)\b/, /\.ya?ml$/i, 1],
  ["SQL_MIGRATION", /\b(?:CREATE|ALTER|DROP)\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?([\w."]+)/i, /(?:^|\/)(?:migrations?|db\/migrate|alembic\/versions|prisma\/migrations)\/.*\.(?:sql|py|ts|js)$/i, 1],
];
for (const [kind, re, paths, name] of UNIVERSAL_SEAMS) RULES.push({ kind, re, ...(paths ? { paths } : {}), ...(name ? { name } : {}), tier: "LEXICAL_CANDIDATE" }); // regex-only: never inflated to SCHEMA_VERIFIED

/** Parse `.blueprint/seams.json` (`{"patterns":[{"name":"x","regex":"..."}]}`) into rules; rejects long / nested-quantifier (ReDoS-prone) patterns. */
export function compileCustomSeams(json: string): { rules: Rule[]; rejected: string[] } {
  const rules: Rule[] = [], rejected: string[] = [];
  let doc: unknown; try { doc = JSON.parse(json); } catch { return { rules, rejected: ["<invalid-json>"] }; }
  const list = (doc as { patterns?: unknown })?.patterns;
  for (const p of (Array.isArray(list) ? list : []).slice(0, 32) as Array<{ name?: unknown; regex?: unknown }>) {
    const src = typeof p?.regex === "string" ? p.regex : "", label = typeof p?.name === "string" ? p.name.slice(0, 64) : src.slice(0, 32);
    if (!src || src.length > 200 || /\([^)]*[+*][^)]*\)\s*[+*{]|\\[1-9]|\(\?[=!<]/.test(src)) { rejected.push(label); continue; }
    try { rules.push({ kind: "CUSTOM", re: new RegExp(src), tier: "LEXICAL_CANDIDATE" }); } catch { rejected.push(label); }
  }
  return { rules, rejected };
}

const nameFromMatch = (m: RegExpMatchArray, r: Rule) =>
  r.kind === "ENV_VAR" || r.kind === "HTTP_ROUTE" ? m.slice(1).find((x) => x !== undefined) : r.name !== undefined ? m[r.name] || undefined : undefined;

const DYNAMIC_RULES: Array<{ reason: DynamicReason; re: RegExp; keepStrings?: boolean }> = [
  { reason: "COMPUTED_ROUTE", re: /\b(?:app|router|server|api|svr|express)\s*\[[^\]]+\]\s*\(/ },
  { reason: "DYNAMIC_TEMPLATE_URL", re: new RegExp(`\\b(?:app|router|server|api|svr)\\s*\\.\\s*(?:${HTTP_VERBS}|use)\\s*\\(\\s*\`[^\`]*\\$\\{`, "i"), keepStrings: true },
  { reason: "DYNAMIC_TEMPLATE_URL", re: /\b(?:fetch|axios(?:\.\w+)?|got|request|EventSource)\s*\(\s*`[^`]*\$\{/, keepStrings: true },
  { reason: "DYNAMIC_ENV_KEY", re: /\b(?:process|Bun|import\.meta)\.env\s*\[\s*(?!["'][^"']*["']\s*\])/, keepStrings: true },
  { reason: "DYNAMIC_ENV_KEY", re: /\bos\.environ\s*\[\s*(?!["'][^"']*["']\s*\])/, keepStrings: true },
  { reason: "DYNAMIC_ENV_KEY", re: /\b(?:std::)?getenv\s*\(\s*(?!")\S/ },
  { reason: "DYNAMIC_ENV_KEY", re: /\bObject\.(?:keys|entries)\s*\(\s*(?:process|Bun)\.env\s*\)|\.\.\.\s*(?:process|Bun)\.env\b/ },
  { reason: "DLOPEN", re: /\b(?:dlopen|dlmopen|dlsym|dlvsym|LoadLibrary(?:Ex)?[AW]?|GetProcAddress)\b|\bctypes\.CDLL\s*\(/ },
  { reason: "DLOPEN", re: /\[\s*["'](?:dlopen|dlmopen|dlsym|dlvsym|LoadLibrary(?:Ex)?[AW]?|GetProcAddress)["']\s*\]/, keepStrings: true },
  { reason: "REFLECTION_MACRO", re: /\b(?:UFUNCTION|UPROPERTY|UCLASS|USTRUCT|UENUM|UINTERFACE|UDELEGATE|GENERATED_BODY|GENERATED_UCLASS_BODY|Q_INVOKABLE|Q_PROPERTY|Q_OBJECT)\b/ },
];

const BINDING_WORDS = /\.def\s*\(|napi_(?:create_function|define_properties)|extern\s+"C"|PYBIND11_|NAPI_|__attribute__\s*\(\(\s*(?:visibility|export)|__declspec\s*\(\s*dllexport|EXPORT_|BIND_|REGISTER_/;
const globalCopy = (re: RegExp) => new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);

function macroBindingFindings(path: string, stripped: string, origLineAt: (off: number) => number): DynamicSeam[] {
  const out: DynamicSeam[] = [], lines = stripped.split("\n");
  for (let i = 0, off = 0; i < lines.length; off += lines[i]!.length + 1, i++) {
    const body = lines[i]!;
    if (/^\s*(?:#|%:|\?\?=)\s*define\b/.test(body) && BINDING_WORDS.test(body) && (/##/.test(body) || /^\s*(?:#|%:|\?\?=)\s*define\s+\w+\s*\(/.test(body))) {
      out.push({ reason: "MACRO_CONSTRUCTED_BINDING", file: path, line: origLineAt(off), evidence: body.trim() });
    }
  }
  return out;
}

export function extractSeams(files: readonly SourceFile[], customRules: readonly Rule[] = []): SeamExtraction {
  const seams: Seam[] = [], dynamic: DynamicSeam[] = [], seen = new Set<string>();
  for (const f of files) {
    const code = isCodeFile(f.path), lang = lexLangFor(f.path), rawModes = rawStringModesFor(f.path), cFam = isCFamilyPath(f.path);
    const { normSrc, spliced, origLineAt } = code ? splicePhase12(f.content, cFam) : { normSrc: f.content, spliced: f.content, origLineAt: (o: number) => f.content.slice(0, o).split("\n").length };
    const text = code ? stripCommentsAndStrings(spliced, true, true, false, rawModes[rawModes.length - 1]!, lang) : f.content;
    const lines = text.split("\n"), rawLines = normSrc.split("\n");

    for (const rule of customRules.length ? [...RULES, ...customRules] : RULES) {
      if (rule.paths && !rule.paths.test(f.path)) continue;
      const gRe = globalCopy(rule.re);
      for (let i = 0, off = 0; i < lines.length; off += lines[i]!.length + 1, i++) {
        gRe.lastIndex = 0;
        for (let m: RegExpExecArray | null; (m = gRe.exec(lines[i]!)) !== null; ) {
          const ln = code ? origLineAt(off + m.index) : i + 1, key = `${rule.kind}|${f.path}|${ln}|${m.index}|${m[0]}`;
          if (!seen.has(key)) {
            seen.add(key);
            const name = nameFromMatch(m, rule);
            seams.push({ kind: rule.kind, file: f.path, line: ln, evidence: (rawLines[ln - 1] ?? "").trim().slice(0, 200), ...(name !== undefined ? { name } : {}), precision_tier: rule.tier ?? "LEXICAL_CANDIDATE" });
          }
          if (m[0].length === 0) break;
        }
      }
    }

    if (!code) continue;
    const seenDyn = new Set<string>();
    for (const spliceTri of cFam && f.content.includes("??") ? [false, true] : [false]) {
      const sp = splicePhase12(f.content, cFam, spliceTri), rLines = sp.normSrc.split("\n");
      for (const allowRaw of rawModes) {
        const wStr = stripCommentsAndStrings(sp.spliced, true, true, false, allowRaw, lang);
        const noStr = stripCommentsAndStrings(sp.spliced, false, true, false, allowRaw, lang);
        for (const dr of DYNAMIC_RULES) {
          const gRe = globalCopy(dr.re);
          for (let m: RegExpExecArray | null; (m = gRe.exec(dr.keepStrings ? wStr : noStr)) !== null; ) {
            const ln = sp.origLineAt(m.index), dk = `${dr.reason}|${ln}`;
            if (!seenDyn.has(dk)) { seenDyn.add(dk); dynamic.push({ reason: dr.reason, file: f.path, line: ln, evidence: (rLines[ln - 1] ?? m[0]).trim().slice(0, 200) }); }
            if (m[0].length === 0) break;
          }
        }
        for (const mb of macroBindingFindings(f.path, stripCommentsAndStrings(sp.spliced, true, true, true, allowRaw, lang), sp.origLineAt)) {
          const dk = `${mb.reason}|${mb.line}`;
          if (!seenDyn.has(dk)) { seenDyn.add(dk); dynamic.push(mb); }
        }
      }
    }
  }
  const kinds_found = [...ALL_SEAM_KINDS, ...UNIVERSAL_SEAM_KINDS].filter((k) => seams.some((s) => s.kind === k));
  return { seams, dynamic, kinds_found, receipt_state: dynamic.length > 0 ? "SEAM_COVERAGE_INCOMPLETE" : null };
}
