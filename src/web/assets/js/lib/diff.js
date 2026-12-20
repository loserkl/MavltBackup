/**
 * Pure line-by-line diff utility (exact LCS for files <= 1,500 lines,
 * linear-time fallback for very large files to avoid UI jank).
 */
export function computeLineDiff(beforeLines, afterLines, maxLcsLines = 1500) {
  const m = beforeLines.length;
  const n = afterLines.length;

  if (m * n > maxLcsLines * maxLcsLines) {
    const ops = [];
    const len = Math.max(m, n);
    for (let i = 0; i < len; i += 1) {
      if (i < m && i < n && beforeLines[i] === afterLines[i]) {
        ops.push({ type: 'same', line: beforeLines[i], oldLine: i + 1, newLine: i + 1 });
      } else {
        if (i < m) ops.push({ type: 'del', line: beforeLines[i], oldLine: i + 1, newLine: null });
        if (i < n) ops.push({ type: 'add', line: afterLines[i], oldLine: null, newLine: i + 1 });
      }
    }
    return ops;
  }

  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      dp[i][j] = beforeLines[i] === afterLines[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (beforeLines[i] === afterLines[j]) {
      ops.push({ type: 'same', line: beforeLines[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: 'del', line: beforeLines[i], oldLine: i + 1, newLine: null });
      i += 1;
    } else {
      ops.push({ type: 'add', line: afterLines[j], oldLine: null, newLine: j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: 'del', line: beforeLines[i], oldLine: i + 1, newLine: null });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: 'add', line: afterLines[j], oldLine: null, newLine: j + 1 });
    j += 1;
  }
  return ops;
}
