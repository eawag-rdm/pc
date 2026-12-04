#!/usr/bin/env bash
# Builds a large test package for pc: every kind of file pc reads, every archive format,
# planted findings and a manifest of what pc should report. See usage below.
set -euo pipefail

usage() {
  cat <<'EOF'
Builds a large, complex test package for pc.

Usage:
  scripts/build-complex-test-case.sh <directory>
  scripts/build-complex-test-case.sh -help

<directory> is created if it is missing. It must be empty, or hold an earlier
build of this script (that build is replaced). About 110 MB are written:

  tree/           about 80 files in folders: text, csv, json, docx, xlsx, PDFs
                  (small, too large, too many pages, publisher PDFs), a 3 MiB
                  and a 12 MiB text file, binary and empty files, junk files and
                  folders, bad file names, an archive inside the package, and
                  made-up passwords and tokens for the secrets check
  flat/           the same files, all at the top level
  archives/       the tree packed as package.zip, package.7z, package.tar and
                  package.tar.gz
  mixed/          the tree with the four archives next to it
  manifest.json   what was planted in which file, and which rule of
                  pc.toml.example should report it

Two builds give the same bytes. Every password, key and token in the package
is made up.

Then scan a layout, for example:
  ./pc -config pc.toml.example -location <directory>/mixed -no-tui -plain

Needs: bash, python3, 7z, gzip, GNU tar and GNU find (as on Linux).
EOF
}

case "${1:-}" in
  "" | -h | -help | --help) usage; exit 0 ;;
  -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
esac
if [ $# -ne 1 ]; then echo "give exactly one directory" >&2; usage >&2; exit 2; fi

for tool in python3 7z gzip tar find; do
  command -v "$tool" > /dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done
if ! tar --version 2> /dev/null | grep -q GNU || ! find --version 2> /dev/null | grep -q GNU; then
  echo "GNU tar and GNU find are needed" >&2; exit 1
fi

mkdir -p "$1"
out="$(cd "$1" && pwd)"
if [ -n "$(ls -A "$out")" ] && [ ! -f "$out/manifest.json" ]; then
  echo "$out is not empty and holds no earlier build: give an empty or a new directory" >&2
  exit 1
fi
rm -rf "${out:?}/tree" "${out:?}/flat" "${out:?}/archives" "${out:?}/mixed" "${out:?}/manifest.json"
mkdir -p "$out/tree" "$out/flat" "$out/archives" "$out/mixed"

# 1. The tree and the manifest (python: PDFs, docx and xlsx need exact bytes).
python3 -I - "$out/tree" "$out/manifest.json" <<'PY'
import json, os, sys, zipfile

root, manifest_path = sys.argv[1], sys.argv[2]
expect = []  # one entry per planted item

def put(rel, data, mode=0o644):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
    os.chmod(path, mode)

def want(rel, rule, kind="finding", configs=("example",), contains=None, note="", member=None):
    """kind: finding (must fire), none (must not fire), maybe (record only), skip (a warning).
    member: the kind when the file is an archive member, if it differs from the top level."""
    expect.append({"file": rel, "rule": rule, "kind": kind, "member": member or kind,
                   "configs": list(configs), "contains": contains, "note": note})

def text_lines(n, tag):
    return "".join(f"{tag} line {i:06d}: measurement value {i * 7 % 1000}\n" for i in range(n))

# ---- PDF writer: a minimal valid PDF, one text line per page -------------------------
def pdf(pages, info=None, pad=0, xmp=None):
    objs = []
    def add(body):
        objs.append(body)
        return len(objs)
    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    pages_id = len(objs) + 1 + 2 * len(pages) + (1 if pad else 0) + (1 if xmp else 0)
    kids = []
    for text in pages:
        stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
        c = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        p = add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 {font} 0 R >> >> /Contents {c} 0 R >>".encode())
        kids.append(p)
    if pad:
        blob = bytes((i * 31 + 7) % 251 for i in range(pad))
        add(b"<< /Length %d >>\nstream\n" % len(blob) + blob + b"\nendstream")
    meta_ref = ""
    if xmp:
        x = xmp.encode()
        m = add(b"<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n" % len(x) + x + b"\nendstream")
        meta_ref = f" /Metadata {m} 0 R"
    assert add(f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {len(kids)} >>".encode()) == pages_id
    catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R{meta_ref} >>".encode())
    info_id = None
    if info:
        info_id = add(("<< " + " ".join(f"/{k} ({v})" for k, v in info.items()) + " >>").encode())
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offsets:
        out += b"%010d 00000 n \n" % o
    trailer = f"<< /Size {len(objs) + 1} /Root {catalog} 0 R" + (f" /Info {info_id} 0 R" if info_id else "") + " >>"
    out += f"trailer\n{trailer}\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)

# ---- OOXML writers (fixed zip dates, stored order) ------------------------------------
def zipbytes(entries):
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()

def docx(paragraphs):
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    return zipbytes([
        ("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
        ("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'),
        ("word/document.xml", '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         f"<w:body>{body}</w:body></w:document>"),
    ])

def xlsx(strings):
    si = "".join(f"<si><t>{s}</t></si>" for s in strings)
    rows = "".join(f'<row r="{i+1}"><c r="A{i+1}" t="s"><v>{i}</v></c></row>' for i in range(len(strings)))
    return zipbytes([
        ("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
         '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
         '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
         '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>'),
        ("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'),
        ("xl/workbook.xml", '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
         'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="data" sheetId="1" r:id="rId1"/></sheets></workbook>'),
        ("xl/_rels/workbook.xml.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
         '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
         '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'),
        ("xl/styles.xml", '<?xml version="1.0"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
         '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="1"><fill><patternFill patternType="none"/></fill></fills>'
         '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="1"><xf xfId="0"/></cellXfs></styleSheet>'),
        ("xl/sharedStrings.xml", f'<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(strings)}" uniqueCount="{len(strings)}">{si}</sst>'),
        ("xl/worksheets/sheet1.xml", f'<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>'),
    ])

KW = "sensitive-content"

# ---- readme --------------------------------------------------------------------------
# Lists most files by name (without extension, which is what ReadMeContainsTOC looks for),
# but deliberately NOT unlisted_file.txt.
listed = ["results_2023", "station_metadata", "analysis", "load_data", "summary_report",
          "measurements", "field data", "deep"]
put("README.md", "# Lake sampling 2023\n\nData of the lake sampling campaign.\n\n## Files\n\n"
    + "".join(f"- {n}\n" for n in listed) + "\nContact: data team.\n")
want("README.md", "readme-present", "none", note="readme at the top level")
want("unlisted_file.txt", "ReadMeContainsTOC", "maybe", note="not listed in README.md (rule synthesized: no explicit rule in the example)")
put("unlisted_file.txt", "A file the readme does not mention.\n")
put("docs/readme.txt", "This readme sits in a subfolder and must not count as the package readme.\n")

# ---- clean control files -------------------------------------------------------------
put("results_2023.csv", "date,station,temp_c\n" + "".join(f"2023-06-{d:02d},S{d % 4},{12 + d % 9}.{d % 10}\n" for d in range(1, 29)))
put("station_metadata.json", json.dumps({"stations": [{"id": f"S{i}", "lat": 47.0 + i / 10, "lon": 8.0 + i / 10} for i in range(4)]}, indent=2) + "\n")
for f in ("results_2023.csv", "station_metadata.json"):
    want(f, "*", "none", configs=("example", "selectors"), note="clean control file")

# ---- names ---------------------------------------------------------------------------
put("Messdaten_Zürich.csv", "a,b\n1,2\n")
want("Messdaten_Zürich.csv", "ascii-names")
put("数据.txt", "numbers\n")
want("数据.txt", "ascii-names")
put("field data.csv", "a,b\n1,2\n")
want("field data.csv", "no-whitespace", "none", member="finding", note="HasNoWhiteSpace serves archive-file-list only")
put("results(v2)&final#.csv", "a,b\n1,2\n")
want("results(v2)&final#.csv", "no-special-chars")
longname = "lake_sampling_campaign_2023_station_S1_temperature_profile_corrected_final.csv"
assert len(longname.encode()) > 64
put(longname, "a,b\n1,2\n")
want(longname, "name-length")

# ---- junk names ----------------------------------------------------------------------
for rel in (".DS_Store", ".Rhistory", ".RData", "old_report.doc", "table.xls", ".coverage"):
    put(rel, "junk\n")
    want(rel, "no-junk-files")
put("__pycache__/mod.cpython-312.pyc", b"\x00\x00junk")
want("__pycache__/mod.cpython-312.pyc", "no-junk-files", note="suffix .pyc")
for rel in (".ipynb_checkpoints/analysis-checkpoint.ipynb", ".idea/workspace.xml", "venv/pyvenv.cfg"):
    put(rel, "junk\n")
    want(rel, "no-junk-files", "maybe", member="finding", note="only the FOLDER name is junk; members carry their path")

# ---- keyword content (one planted keyword per file) -----------------------------------
plants = [
    ("scripts/load_data.py", "import pandas as pd\ndf = pd.read_csv('/home/jdoe/lake/raw.csv')\n", "/home/"),
    ("scripts/analysis.R", 'data <- read.csv("/Users/jdoe/lake/raw.csv")\nsummary(data)\n', "/Users/"),
    ("notes/summary_report.md", "# Summary\nRaw files were on C:\\Users\\jdoe\\Desktop before upload.\n", "C:\\Users\\"),
    ("config/settings.yaml", "storage: Q:\\lab\\lake\nformat: csv\n", "Q:"),
    ("notes/admin_notes.txt", "Ask the admin for access.\n", "admin"),
    ("notes/permissions.txt", "Only root may write here.\n", "root"),
    ("notes/noext", "the superuser account owns the files\n", "superuser"),
    ("notes/upper_case.txt", "Contact the ADMIN team.\n", "ADMIN"),
]
for rel, body, kw in plants:
    put(rel, body)
    if kw == "ADMIN":
        want(rel, KW, "maybe", note="keyword in upper case; the example's keyword rule is case-insensitive per its comment")
    else:
        want(rel, KW, contains=kw)

put("reports/measurements.docx", docx(["Lake measurements 2023.", "Files copied from /home/lab/archive."]))
want("reports/measurements.docx", KW, contains="/home/")
put("reports/inventory.xlsx", xlsx(["station", "S1", "owner: superuser"]))
want("reports/inventory.xlsx", KW, contains="superuser")

# ---- PDFs ----------------------------------------------------------------------------
put("reports/protocol.pdf", pdf(["Sampling protocol", "Data stored under /home/lab/protocols"]))
want("reports/protocol.pdf", KW, contains="/home/")
big = pdf(["Large report admin appendix"], pad=5_300_000)
assert len(big) > 5 << 20
put("reports/large_report.pdf", big)
want("reports/large_report.pdf", KW, "skip", note="over maxPDFFileSize (5 MiB): not read")
put("reports/long_report.pdf", pdf([f"page {i} admin" for i in range(42)]))
want("reports/long_report.pdf", KW, "skip", note="42 pages, over maxPDFPages (40)")
put("reports/fake.pdf", "This is plain text named .pdf; root\n")
want("reports/fake.pdf", KW, "maybe", note="not a real PDF")

# publisher PDFs
put("papers/1-s2.0-S0043135421001234-main.pdf",
    pdf(["Water Research article"], info={"Title": "Lake sampling", "doi": "10.1016/j.watres.2021.117001"}))
want("papers/1-s2.0-S0043135421001234-main.pdf", "publisher-pdfs")
put("papers/article_acs.pdf", pdf(["Environ. Sci. Technol. article"], info={"WPS-ARTICLEDOI": "10.1021/acs.est.1c01234"}))
want("papers/article_acs.pdf", "publisher-pdfs", member="none", note="DOI only in the PDF's metadata: an archive member is checked by its name")
put("papers/dataset_description.pdf", pdf(["Dataset description"], info={"Subject": "doi:10.5281/zenodo.1234567"}))
want("papers/dataset_description.pdf", "publisher-pdfs", "none", note="Zenodo DOI is not a publisher")

# ---- large text: streaming boundary and member size ----------------------------------
chunk = 1 << 20
base = bytearray(text_lines(80000, "stream").encode())[: 3 * chunk]
assert len(base) == 3 * chunk
def plant(buf, at, word):
    buf[at:at + len(word)] = word.encode()
plant(base, 1000, "/home/")                   # before the 1 MiB boundary
plant(base, chunk - 4, "superuser")           # across the boundary
plant(base, 2 * chunk + 5000, "C:\\Users\\")  # after it
put("data/large_streamed.txt", bytes(base))
want("data/large_streamed.txt", KW, contains="/home/")
want("data/large_streamed.txt", KW, contains="superuser", note="keyword spans the 1 MiB chunk boundary")
want("data/large_streamed.txt", KW, contains="C:\\Users\\")
huge = bytearray(text_lines(320000, "huge").encode())[: 12 * chunk]
assert len(huge) == 12 * chunk
plant(huge, 11 * chunk, "admin")
put("data/huge_table.txt", bytes(huge))
want("data/huge_table.txt", KW, contains="admin", note="12 MiB: read as a stream, at the top level and as an archive member")

# ---- binary, empty -------------------------------------------------------------------
noise = bytes((i * 131 + 17) % 256 for i in range(20000))
put("data/raw_sensor.bin", noise[:5000] + b"admin" + noise[5000:])
want("data/raw_sensor.bin", KW, "none", note="binary: not scanned as text")
put("data/empty.csv", "")
put("data/blank.txt", "   \n\n\t\n")

# ---- secrets: the .agent folder and one script ---------------------------------------
# Every value is made up. Each is written in two pieces so that secret scanners of this
# repository do not report the script; the built files hold them in one piece.
put(".agent/.env",
    "AWS_ACCESS_KEY_ID=AK" "IAZ3MQLX7QHT2V4KPD\n"
    "AWS_SECRET_ACCESS_KEY=k7Rv2" "Qm9Xa4Lp8Wt1Zy6Bn3Cd5Hj0Fg2Se9Ua7Ki\n"
    "GITHUB_TOKEN=gh" "p_R7mK2pQ9xV4nL8sT1wZ6yB3cF5hJ0dG2aE9u\n"
    "SLACK_BOT_TOKEN=xo" "xb-482910374651-5829103746512-Qm7Rv2Xa4Lp8Wt1Zy6Bn3Cd5\n"
    "STRIPE_SECRET_KEY=sk_" "live_51Hq7Rv2Qm9Xa4Lp8Wt1Zy6Bn3Cd5Hj0Fg\n"
    "DATABASE_URL=postgres://lakeuser:Vx7q2" "Lm9Rt4w@db.internal.example:5432/lake\n")
put(".agent/credentials",
    "[default]\naws_access_key_id = AK" "IAQ4LX7MZ2RT5VHK3N\n"
    "aws_secret_access_key = Zp4Qx" "8Lm2Rv7Wt1Ky6Bn3Cd5Hj9Fg0Se2Ua7Xi\n")
put(".agent/settings.json", json.dumps({
    "openai_api_key": "sk-" "proj-Qm7Rv2Xa4Lp8Wt1Zy6Bn3Cd5Hj0Fg2Se9Ua7KiT3Bl",
    "api_key": "x8f3K" "9mQ2vL7pR4tW1zY6bN0cH5jD3gS",
    "password": "Summer" "2024!"}, indent=2) + "\n")
put(".agent/id_rsa",
    "-----BEGIN RSA PRIVATE" " KEY-----\n"
    "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
    "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"
    "LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo\n"
    "9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvre\n"
    "-----END RSA PRIVATE" " KEY-----\n")
put(".agent/notes.md", "# access\nuser: admin\npass" "word = \"hunter2\"\ndb_pass" "word: Winter2023!\n")
for rel in (".agent/.env", ".agent/credentials", ".agent/id_rsa"):
    want(rel, "secret-scan", note="planted secret")
want(".agent/settings.json", "secret-scan", "maybe", note="API keys in JSON")
want(".agent/notes.md", "secret-scan", "maybe", note="low-entropy passwords; scanners often miss these")
put("scripts/connect.py", 'import psycopg2\nconn = psycopg2.connect(host="db", user="lake", pass' 'word="Vx7q2Lm9' 'Rt4wQz8K")\n')
want("scripts/connect.py", "secret-scan", "maybe", note="hard-coded DB password in code")

# ---- structure ------------------------------------------------------------------------
put("a/b/c/d/e/deep.txt", "five folders down\n")
for i in range(30):
    put(f"many/sample_{i:02d}.csv", f"id,value\n{i},{i * i}\n")
os.makedirs(os.path.join(root, "empty_folder"), exist_ok=True)
# an archive inside the package: pc checks its name, it does not open archives in archives
put("inner/nested.zip", zipbytes([("inside.txt", "the admin password is in here\n")]))
want("inner/nested.zip", KW, "none", note="pc does not open an archive inside an archive; in the tree it is an ordinary archive (inside.txt is then its member)")

with open(manifest_path, "w") as f:
    json.dump({"expect": expect}, f, indent=1)
print(f"tree: {sum(len(fs) for _, _, fs in os.walk(root))} files, {len(expect)} expectations")
PY

# Fixed dates on everything, so archives are byte-identical between builds.
find "$out/tree" -exec touch -h -d "2024-01-01 00:00:00 UTC" {} +

# 2. flat: every file at the top level under its base name (base names are unique).
find "$out/tree" -type f | while IFS= read -r f; do
  b="$(basename "$f")"
  if [ -e "$out/flat/$b" ]; then echo "duplicate base name: $b" >&2; exit 1; fi
  cp -p "$f" "$out/flat/$b"
done

# 3. archives: the same members in every format.
( cd "$out/tree"
  # member names without a leading ./, like the zip and 7z ones
  find . -mindepth 1 -maxdepth 1 -printf '%P\0' | LC_ALL=C sort -z |
    tar --sort=name --mtime="2024-01-01 00:00:00 UTC" --owner=0 --group=0 --numeric-owner \
        --null -T - -cf "$out/archives/package.tar"
  gzip -n -9 -c "$out/archives/package.tar" > "$out/archives/package.tar.gz"
  7z a -tzip -mx=6 "$out/archives/package.zip" . >/dev/null
  7z a -t7z -mx=6 "$out/archives/package.7z" . >/dev/null )

# 4. mixed: the tree with the archives next to it.
cp -a "$out/tree/." "$out/mixed/"
cp -p "$out/archives/"* "$out/mixed/"

echo "built:"; du -sh "$out"/tree "$out"/flat "$out"/archives "$out"/mixed
ls -l "$out/archives"
