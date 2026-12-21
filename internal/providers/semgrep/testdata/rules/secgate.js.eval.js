function handler(req) {
  // ruleid: secgate.js.eval
  eval(req.query.code);
  // ruleid: secgate.js.eval
  const f = new Function("a", req.body);
  // ok: secgate.js.eval
  eval("1 + 1");
  // ok: secgate.js.eval
  const g = new Function("a", "return a");
  return [f, g];
}
