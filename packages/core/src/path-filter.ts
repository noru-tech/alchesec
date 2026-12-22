export interface PathFilter {
  include?: string[];
  exclude?: string[];
}

const TOKEN = /\*\*\/|\*\*|[\\^$.|+()[\]{}*?,]/g;

/**
 * Converts a config `include` / `exclude` pattern to a RegExp over `/`-separated paths
 * relative to the scanned directory. Supports `*`, `**`, `?`, and `{a,b}`. A pattern whose
 * last segment has no wildcard may name a directory, and then covers everything below it.
 */
function globToRegExp(pattern: string): RegExp {
  // Drops a leading "./" and any leading or trailing "/".
  const glob = pattern
    .split("/")
    .filter((segment) => segment !== "" && segment !== ".")
    .join("/");
  const hasBraces = /\{[^{}]*\}/.test(glob);
  const source = glob.replace(TOKEN, (token) => {
    if (token === "**/") return "(?:.*/)?";
    if (token === "**") return ".*";
    if (token === "*") return "[^/]*";
    if (token === "?") return "[^/]";
    if (hasBraces && token === "{") return "(?:";
    if (hasBraces && token === "}") return ")";
    if (hasBraces && token === ",") return "|";
    return `\\${token}`;
  });
  const lastSegment = glob.slice(glob.lastIndexOf("/") + 1);
  return new RegExp(`^${source}${/[*?]/.test(lastSegment) ? "" : "(?:/.*)?"}$`);
}

/** Returns a predicate over `/`-separated relative paths. `exclude` wins over `include`. */
export function createPathFilter(filter: PathFilter): (relativePath: string) => boolean {
  const compile = (patterns: string[] | string | undefined) =>
    (typeof patterns === "string" ? [patterns] : (patterns ?? [])).map(globToRegExp);
  const include = compile(filter.include);
  const exclude = compile(filter.exclude);
  return (path) =>
    (include.length === 0 || include.some((re) => re.test(path))) &&
    !exclude.some((re) => re.test(path));
}
