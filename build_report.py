import csv
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

def ensure_report_packages():
    import importlib.util
    import subprocess

    missing = [name for name, module in (("matplotlib", "matplotlib"), ("python-docx", "docx"))
               if importlib.util.find_spec(module) is None]
    if not missing:
        return
    print("The report needs " + " and ".join(missing)
          + (", which are" if len(missing) > 1 else ", which is") + " not installed.")
    answer = input("Install them now with pip? (Y/n): ").strip().lower()
    if answer and not answer.startswith("y"):
        sys.exit("Install them with: python -m pip install " + " ".join(missing))
    if subprocess.run([sys.executable, "-m", "pip", "install", *missing]).returncode != 0:
        sys.exit("pip could not install " + " and ".join(missing) + ".")

ensure_report_packages()

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import LogLocator

HERE = Path(__file__).resolve().parent

HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]

KEM_ALGORITHMS = [
    "RSA-OAEP-3072",
    "RSA-OAEP-7680",
    "ECDH-P-256",
    "ECDH-P-384",
    "ECDH-P-521",
    "X25519",
    "ML-KEM-768",
    "ML-KEM-1024",
]
SIGNATURE_ALGORITHMS = [
    "RSA-PSS-3072",
    "RSA-PSS-7680",
    "ECDSA-P-256",
    "ECDSA-P-384",
    "ECDSA-P-521",
    "Ed25519",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
]
AEAD_ALGORITHMS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
MESSAGE_LENGTHS = [64, 1024, 16_384, 1_048_576]

PARTS = {
    "kem": (KEM_ALGORITHMS, ["keygen", "encapsulate", "decapsulate"]),
    "signature": (SIGNATURE_ALGORITHMS, ["keygen", "sign", "verify"]),
    "aead": (AEAD_ALGORITHMS, ["encrypt", "decrypt"]),
}

OPERATION_COLOURS = ["#1f5fa8", "#e08a1e", "#3a9a5b"]
AEAD_STYLES = {
    "AES-128-GCM": ("#1f5fa8", "o", "-"),
    "AES-256-GCM": ("#e08a1e", "s", "-"),
    "ChaCha20-Poly1305": ("#3a9a5b", "^", "--"),
    "AES-256-GCM-SIV": ("#b8336a", "D", "--"),
}

def expected_runs(part, algorithm, operation):
    if algorithm.startswith("RSA-") and operation == "keygen":
        return 21
    return 101

def expected_keys():
    keys = []
    for part, (algorithms, operations) in PARTS.items():
        for algorithm in algorithms:
            for operation in operations:
                lengths = MESSAGE_LENGTHS if part == "aead" else [0]
                for message_bytes in lengths:
                    keys.append((part, algorithm, operation, message_bytes))
    return keys

def load_raw(path):
    runs = defaultdict(dict)
    with open(path, newline="", encoding="utf-8") as file:
        reader = csv.reader(file)
        header = next(reader)
        if header != HEADER:
            sys.exit(f"{path}: header is {header}, expected {HEADER}")
        for line_number, row in enumerate(reader, start=2):
            if len(row) != 6:
                sys.exit(f"{path}:{line_number}: expected 6 fields, got {row}")
            part, algorithm, operation, message_bytes, run, nanoseconds = row
            key = (part, algorithm, operation, int(message_bytes))
            run = int(run)
            if run in runs[key]:
                sys.exit(f"{path}:{line_number}: duplicate run {run} for {key}")
            runs[key][run] = int(nanoseconds)

    problems = []
    wanted = expected_keys()
    for key in wanted:
        if key not in runs:
            problems.append(f"missing measurement {key}")
            continue
        count = expected_runs(*key[:3])
        if sorted(runs[key]) != list(range(count)):
            problems.append(f"{key} has runs {min(runs[key])}..{max(runs[key])} "
                            f"({len(runs[key])} rows), expected 0..{count - 1}")
    for key in runs:
        if key not in wanted:
            problems.append(f"unexpected measurement {key}")
    if problems:
        sys.exit(f"{path} does not match the brief:\n  " + "\n  ".join(problems))

    return {key: [by_run[run] for run in range(len(by_run))] for key, by_run in runs.items()}

def summarise(times_ns):
    data = times_ns[1:]
    q1, _, q3 = statistics.quantiles(data, n=4)
    return {
        "median": statistics.median(data) / 1e6,
        "iqr": (q3 - q1) / 1e6,
        "q1": q1 / 1e6,
        "q3": q3 / 1e6,
        "n": len(data),
    }

def compute_stats(raw):
    return {key: summarise(times) for key, times in raw.items()}

def sig(value, figures=3):
    if value == 0:
        return "0"
    exponent = math.floor(math.log10(abs(value)))
    rounded = round(value, figures - 1 - exponent)
    if rounded == 0:
        return "0"
    exponent = math.floor(math.log10(abs(rounded)))
    decimals = max(0, figures - 1 - exponent)
    return f"{rounded:.{decimals}f}"

def length_label(message_bytes):
    return f"{message_bytes:,} B"

def table_rows(stats, part):
    algorithms, operations = PARTS[part]
    rows = []
    for algorithm in algorithms:
        lengths = MESSAGE_LENGTHS if part == "aead" else [0]
        for message_bytes in lengths:
            row = [algorithm]
            if part == "aead":
                row.append(length_label(message_bytes))
            for operation in operations:
                s = stats[(part, algorithm, operation, message_bytes)]
                row += [sig(s["median"]), sig(s["iqr"])]
            rows.append(row)
    return rows

def table_header(part):
    _, operations = PARTS[part]
    first = ["Algorithm"] + (["Message"] if part == "aead" else [])
    return first, operations

def style_log_axis(axis):
    axis.set_major_locator(LogLocator(base=10))
    axis.set_minor_locator(LogLocator(base=10, subs=range(2, 10)))

def bar_plot(stats, part, label, path):
    algorithms, operations = PARTS[part]
    figure, axes = plt.subplots(figsize=(10, 5.2))
    width = 0.8 / len(operations)
    for index, operation in enumerate(operations):
        medians = [stats[(part, a, operation, 0)]["median"] for a in algorithms]
        positions = [i + (index - (len(operations) - 1) / 2) * width for i in range(len(algorithms))]
        axes.bar(positions, medians, width, label=operation, color=OPERATION_COLOURS[index],
                 edgecolor="black", linewidth=0.4, zorder=3)
    axes.set_yscale("log")
    style_log_axis(axes.yaxis)
    axes.set_xticks(range(len(algorithms)))
    axes.set_xticklabels(algorithms, rotation=30, ha="right")
    axes.set_xlabel("Algorithm")
    axes.set_ylabel("Median time (ms, log scale)")
    title = "Key establishment" if part == "kem" else "Digital signatures"
    axes.set_title(f"{title}: median time of each operation ({label})")
    axes.grid(axis="y", which="major", linestyle=":", linewidth=0.7, zorder=0)
    axes.legend(title="Operation")
    figure.tight_layout()
    figure.savefig(path, dpi=200)
    plt.close(figure)

def aead_plot(stats, label, path):
    figure, axes = plt.subplots(figsize=(8, 5.2))
    for algorithm in AEAD_ALGORITHMS:
        colour, marker, line = AEAD_STYLES[algorithm]
        medians = [stats[("aead", algorithm, "encrypt", n)]["median"] for n in MESSAGE_LENGTHS]
        axes.plot(MESSAGE_LENGTHS, medians, marker=marker, linestyle=line, color=colour,
                  label=algorithm)
    axes.set_xscale("log")
    axes.set_yscale("log")
    style_log_axis(axes.xaxis)
    style_log_axis(axes.yaxis)
    axes.set_xticks(MESSAGE_LENGTHS)
    axes.set_xticklabels([length_label(n) for n in MESSAGE_LENGTHS])
    axes.set_xlabel("Message length (bytes, log scale)")
    axes.set_ylabel("Median encrypt time (ms, log scale)")
    axes.set_title(f"Authenticated encryption: median encrypt time ({label})")
    axes.grid(which="major", linestyle=":", linewidth=0.7)
    axes.legend(title="Algorithm")
    figure.tight_layout()
    figure.savefig(path, dpi=200)
    plt.close(figure)

def build_docx(run, output):
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt

    document = Document()
    for section in document.sections:
        section.left_margin = section.right_margin = Cm(2)
        section.top_margin = section.bottom_margin = Cm(2)
    document.styles["Normal"].font.name = "Calibri"
    document.styles["Normal"].font.size = Pt(11)
    label = run["label"]

    def caption(text):
        paragraph = document.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.add_run(text).font.size = Pt(9.5)

    def shade(cell, colour):
        properties = cell._tc.get_or_add_tcPr()
        fill = OxmlElement("w:shd")
        fill.set(qn("w:val"), "clear")
        fill.set(qn("w:fill"), colour)
        properties.append(fill)

    def results_table(part):
        first, operations = table_header(part)
        rows = table_rows(run["stats"], part)
        table = document.add_table(rows=2 + len(rows), cols=len(first) + 2 * len(operations))
        table.autofit = False
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        for i, name in enumerate(first):
            table.cell(0, i).merge(table.cell(1, i)).text = name
        for j, operation in enumerate(operations):
            column = len(first) + 2 * j
            table.cell(0, column).merge(table.cell(0, column + 1)).text = operation
            table.cell(1, column).text = "Median"
            table.cell(1, column + 1).text = "IQR"
        for r, row in enumerate(rows, start=2):
            for c, value in enumerate(row):
                table.cell(r, c).text = value
        widths = [Cm(3.4)] + ([Cm(2.4)] if part == "aead" else []) + \
            [Cm(2.2 if part != "aead" else 2.5)] * (2 * len(operations))
        for c, column in enumerate(table.columns):
            column.width = widths[c]
        for r, table_row in enumerate(table.rows):
            if r < 2:
                header = OxmlElement("w:tblHeader")
                header.set(qn("w:val"), "true")
                table_row._tr.get_or_add_trPr().append(header)
            for c, cell in enumerate(table_row.cells):
                cell.width = widths[c]
                for paragraph in cell.paragraphs:
                    if r == 0 and c >= len(first):
                        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    else:
                        paragraph.alignment = (WD_ALIGN_PARAGRAPH.LEFT if c < len(first)
                                               else WD_ALIGN_PARAGRAPH.RIGHT)
                    paragraph.paragraph_format.keep_with_next = r < 2
                    paragraph.paragraph_format.space_after = Pt(0)
                    for text_run in paragraph.runs:
                        text_run.font.size = Pt(9)
                        text_run.bold = r < 2
                if r < 2:
                    shade(cell, "DCE6F1")
        names = {"kem": "Key establishment", "signature": "Digital signatures",
                 "aead": "Authenticated encryption"}
        caption(f"{names[part]}, {label}: median and IQR in milliseconds.")

    def figure(path, text):
        document.add_picture(str(path), width=Cm(15))
        document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        document.paragraphs[-1].paragraph_format.keep_with_next = True
        caption(text)

    titles = [("kem", "Key Establishment"), ("signature", "Digital Signatures"),
              ("aead", "Authenticated Encryption")]
    second = run["name"] == "run-2"
    if second:
        document.add_heading("Part 5: A Second Environment", level=1)
    for number, (part, title) in enumerate(titles, start=2):
        heading = (document.add_heading(f"{title} ({label})", level=2) if second
                   else document.add_heading(f"Part {number}: {title}", level=1))
        if number > 2:
            heading.paragraph_format.page_break_before = True
        results_table(part)
        if part == "aead":
            figure(run["dir"] / "aead_plot.png",
                   f"Authenticated encryption, {label}: median encrypt time against "
                   "message length.")
        else:
            figure(run["dir"] / f"{part}_plot.png",
                   f"{title}, {label}: median time of each operation.")
    document.save(output)

def main():
    runs = [(HERE / "results" / name, label) for name, label in
            (("run-1", "usual machine"), ("run-2", "second environment"))
            if (HERE / "results" / name / "raw.csv").exists()]
    if not runs:
        sys.exit(f"No results/run-1/raw.csv or results/run-2/raw.csv in {HERE}.\n"
                 "Run my_project.py first, e.g.  python my_project.py results/run-1")

    for directory, label in runs:
        raw = load_raw(directory / "raw.csv")
        stats = compute_stats(raw)
        out = HERE / "report" / directory.name
        out.mkdir(parents=True, exist_ok=True)
        bar_plot(stats, "kem", label, out / "kem_plot.png")
        bar_plot(stats, "signature", label, out / "signature_plot.png")
        aead_plot(stats, label, out / "aead_plot.png")
        build_docx({"dir": out, "label": label, "stats": stats, "name": directory.name},
                   out / "tables.docx")
        print(f"{directory.name}: raw.csv OK ({sum(len(t) for t in raw.values())} rows); "
              f"tables and plots written to {out}")

if __name__ == "__main__":
    main()
