const cp = require('child_process');

function run(name) {
  // ruleid: secgate.js.child-process-exec
  cp.exec("ls " + name);
  // ruleid: secgate.js.child-process-exec
  require('child_process').execSync(name);
  // ok: secgate.js.child-process-exec
  cp.exec("ls -l");
  // ok: secgate.js.child-process-exec
  cp.execFile("ls", [name]);
}
