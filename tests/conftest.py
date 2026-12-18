import os
import tempfile
from pathlib import Path


# Set this before pytest imports app modules during test collection.
_test_directory = tempfile.TemporaryDirectory(prefix="securecare-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_test_directory.name) / 'clinic.db'}"
