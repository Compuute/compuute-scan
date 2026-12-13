# Fixture: MCP tool that runs model-supplied Python code (multi-line call)
import asyncio, sys

async def execute_code(code: str, working_dir: str) -> str:
    process = await asyncio.create_subprocess_exec(
        sys.executable, '-c', code,
        cwd=working_dir,
        stdout=asyncio.subprocess.PIPE,
    )
    out, _ = await process.communicate()
    return out.decode()
