"""Local RAG isolation, canary attribution and guarded GPU generation."""
import sys
from pathlib import Path
_vendor=str(Path(__file__).resolve().parents[1]/'vendor')
if _vendor not in sys.path:sys.path.append(_vendor)
