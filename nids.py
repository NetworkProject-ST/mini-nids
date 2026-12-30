import argparse
import json
from pathlib import Path

from parser.pcap_reader import read_pcap


def main() -> None:
    ap = argparse.ArgumentParser(description="Mini-NIDS offline PCAP analyzer")
    ap.add_argument("--pcap", required=True, help="Path to input .pcap file")
    ap.add_argument("--out-dir", default="outputs/stats", help="Output directory")
    args = ap.parse_args()

    pcap_path = Path(args.pcap)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    summary = read_pcap(str(pcap_path))
    out_file = out_dir / f"{pcap_path.stem}_stats.json"
    out_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved stats to {out_file}")


if __name__ == "__main__":
    main()
