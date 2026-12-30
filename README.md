# Mini-NIDS — سیستم تشخیص نفوذ شبکه

پیاده‌سازی سبک و ماژولار از **Mini-NIDS** با پایتون برای خواندن فایل‌های `pcap` و `pcapng` (با تشخیص endianness)، پارس دستی هدرهای Ethernet، ARP، IPv4، TCP، UDP و DNS و اجرای دیتکتورها برای تولید گزارش JSON.

## ساختار پروژه
- `nids.py`: اجرای دسته‌جمعی و تولید `outputs/report.json`
- `parser/`: `headers.py`, `pcap_reader.py`, `l3_l4.py`
- `detectors/`: `alerts.py`, `arp_spoofing.py`, `dns_spoofing.py`, `port_scan.py`, `syn_flood.py`
- `outputs/report.json`: خروجی اجرا روی ۷ فایل دیتاست
- `REPORT.md`: تحلیل نتایج، خطاهای کاذب و محدودیت‌ها

## اجرا
```bash
python3 nids.py --pcaps-dir pcaps --out outputs/report.json
