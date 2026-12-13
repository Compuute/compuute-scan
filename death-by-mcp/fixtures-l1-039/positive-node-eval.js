// Fixture: MCP tool that evaluates a script through node -e
const { spawn } = require('child_process');

function runScript(script) {
  return spawn('node', ['-e', script], { stdio: 'pipe' });
}
module.exports = { runScript };
