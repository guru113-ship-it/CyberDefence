"""Optional download helper for verified public CSV flow metadata only."""
import hashlib
from urllib.request import urlopen
from field_data import EXTERNAL, ROOT, check

if __name__ == "__main__":
    (ROOT / ".demo").mkdir(exist_ok=True)
    for name, (url,expected) in EXTERNAL.items():
        target = ROOT / ".demo" / name
        if target.exists():
            check(name,expected)
            print(name,"already verified")
            continue
        temp = target.with_suffix(".part")
        h = hashlib.sha256()
        with urlopen(url,timeout=120) as r, temp.open("wb") as f:
            while chunk := r.read(1024*1024):
                h.update(chunk)
                f.write(chunk)
        if h.hexdigest()!=expected:
            raise ValueError("Source changed, refusing to load "+name)
        temp.rename(target)
        print(name,"downloaded and verified")
