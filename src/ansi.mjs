export function shouldUseColor({ noColor = false, stream = process.stdout, env = process.env } = {}) {
  if (noColor) return false;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0' && env.FORCE_COLOR !== '') return true;
  return Boolean(stream?.isTTY);
}

export function createStyler(enabled) {
  if (!enabled) {
    return { bold: (s) => s, red: (s) => s, yellow: (s) => s, green: (s) => s, cyan: (s) => s, dim: (s) => s };
  }
  return {
    bold: (s) => `\x1b[1m${s}\x1b[0m`,
    red: (s) => `\x1b[31m${s}\x1b[0m`,
    yellow: (s) => `\x1b[33m${s}\x1b[0m`,
    green: (s) => `\x1b[32m${s}\x1b[0m`,
    cyan: (s) => `\x1b[36m${s}\x1b[0m`,
    dim: (s) => `\x1b[2m${s}\x1b[0m`,
  };
}
