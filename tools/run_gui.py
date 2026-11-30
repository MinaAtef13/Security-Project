"""Start the SecureVoice desktop app from the project folder.

  .venv\\Scripts\\python.exe tools\\run_gui.py                     (role picker)
  .venv\\Scripts\\python.exe tools\\run_gui.py --role destination
  .venv\\Scripts\\python.exe tools\\run_gui.py --role relay --lan
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.gui.app import main  # noqa: E402

sys.exit(main())
