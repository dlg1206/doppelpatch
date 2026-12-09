"""
File: exec.py

Description: Shared exec subshell wrapper

@author Derek Garcia
"""
import subprocess
from subprocess import DEVNULL, PIPE
from typing import Any

import loggy


def exec_cmd(args: list[str],
             check=True,
             quiet: bool = True,
             **kwargs) -> None | str:
    """
    Wrapper for shell commands with command params

    :param args: Shell args
    :param check: Raise CalledProcessError if non-zero exit
    :param quiet: Suppress output (Default: True)
    :param kwargs: Additional process args
    :returns: None if quiet is false, stdout otherwise
    :raises CalledProcessError: If shell command fails
    """
    params: dict[str, Any] = (
        {'stdout': DEVNULL, 'stderr': PIPE, 'text': True}
        if quiet else
        {'capture_output': True, 'text': True}
    )

    loggy.debug_info("Running shell command", cmd=f"{' '.join(args)}")
    try:
        out = subprocess.run(args, check=check, **{**params, **kwargs})
        return None if out.stdout is None else out.stdout.strip()
    except subprocess.CalledProcessError as e:
        loggy.debug_error("Command failed",
                          cmd=' '.join(args),
                          stderr=(e.stderr or b'').decode() if isinstance(e.stderr, bytes) else e.stderr)
        raise
