// Fixture: shell -c with an interpolated tool argument
import { execFile } from 'child_process';

export function grep(pattern: string, dir: string) {
  execFile('bash', ['-c', `grep -r ${pattern} ${dir}`], () => {});
}
