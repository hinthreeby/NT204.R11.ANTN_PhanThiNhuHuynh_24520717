# Test - Payload không decode được

## Mục tiêu

Kiểm tra chương trình không dừng khi HTTP payload chứa byte không phải UTF-8 hợp lệ, kể cả khi stdout không hỗ trợ Unicode (ví dụ stdout bị redirect trên Windows, encoding cp1252).

## Input/Scenario

`input.pcap` (tạo bởi `generate.py`) chứa 1 TCP packet tới port 80 với HTTP request có header `X-Test: \xff\xfe\xfa`.

## Cách chạy

Chạy từ thư mục gốc repository:

```powershell
python main.py --pcap TEST/BaiTap1/decode_error/input.pcap --output TEST/BaiTap1/decode_error/events.jsonl > TEST/BaiTap1/decode_error/result.txt
```

## Kết quả mong đợi

- Chương trình không crash, exit code 0, không có `UnicodeEncodeError` dù stdout bị redirect.
- Event được ghi vào `events.jsonl` với `preprocess_status` là `partial` và `decoder.status` là `partial` kèm lý do.
- Request line (`method=GET`, `uri=/test`) vẫn được parse.

## Kết quả hiện tại

Chạy với stdout redirect và `PYTHONUTF8=0`, `PYTHONIOENCODING=cp1252`: exit code 0, xử lý 1 packet, event `partial` như mong đợi; `result.txt` là output thực tế của lần chạy này. Console dùng `json.dumps(..., ensure_ascii=True)` nên ký tự không in được được escape thay vì gây lỗi.

**Trạng thái: PASS**

## Minh chứng hiện có

- `generate.py`
- `input.pcap`
- `events.jsonl`
- `result.txt`
