// Fixture: runs a reviewed script file, no inline-code flag
const { spawn } = require('child_process');
const path = require('path');

function runWorker(input) {
  return spawn(process.execPath, [path.join(__dirname, 'worker.js'), '--input', input]);
}
module.exports = { runWorker };
