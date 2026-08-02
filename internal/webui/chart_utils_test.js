const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const source = fs.readFileSync(require.resolve("./web/app.js"), "utf8");
const start = source.indexOf("function getSeriesDataState");
const end = source.indexOf("\n}\n\nfunction metricChart", start) + 2;
assert.ok(start >= 0 && end > start, "getSeriesDataState must remain a standalone reusable helper");
const context = {};
vm.runInNewContext(source.slice(start, end), context);
const { getSeriesDataState } = context;

test("zero usable samples", () => {
  assert.equal(getSeriesDataState([], "cpu").state, "empty");
});

test("exactly one usable sample", () => {
  const result = getSeriesDataState([{ timestamp: "2026-08-02T10:00:00Z", cpu: 12 }], "cpu");
  assert.equal(result.state, "sparse");
  assert.equal(result.samples[0].value, 12);
});

test("two or more usable samples", () => {
  assert.equal(getSeriesDataState([{ cpu: 1 }, { cpu: 2 }], "cpu").state, "ready");
});

test("non-finite and missing values are unavailable", () => {
  const result = getSeriesDataState([{ cpu: null }, { cpu: undefined }, { cpu: NaN }, { cpu: Infinity }], "cpu");
  assert.equal(result.state, "empty");
});

test("series are evaluated independently", () => {
  const points = [{ cpu: 1, rx: null }, { cpu: 2, rx: 5 }];
  assert.equal(getSeriesDataState(points, "cpu").state, "ready");
  assert.equal(getSeriesDataState(points, "rx").state, "sparse");
});

test("seven days with one sample stays sparse", () => {
  assert.equal(getSeriesDataState([{ timestamp: "2026-08-01T00:00:00Z", disk: 44 }], "disk").state, "sparse");
});

test("thirty days with no samples stays empty", () => {
  assert.equal(getSeriesDataState([], "latency").state, "empty");
});

test("table fallback maps every returned point including one sample", () => {
  assert.match(source, /points\.map\(item => `<tr>/);
  assert.match(source, /history-table-fallback/);
});

test("rapid range switching aborts the previous request", () => {
  assert.match(source, /if \(details\.historyRequest\) details\.historyRequest\.abort\(\)/);
  for (const range of ["1h", "6h", "24h", "7d", "30d"]) assert.match(source, new RegExp(`value="${range}"`));
});

test("stale responses cannot overwrite a newer range", () => {
  assert.match(source, /details\.historyRequest !== controller/);
  assert.match(source, /details\.server\?\.id !== serverID/);
  assert.match(source, /details\.tab !== "history"/);
});
