# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Entry point for the docker-tags action.

Run in isolated mode (``python -I``), which keeps the caller's working
directory off the import path, so a checked-out repository cannot
shadow the action's own modules. The action's directory is added here.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts.run_action import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
