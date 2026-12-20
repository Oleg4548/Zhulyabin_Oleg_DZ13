"""ДЗ 13 — API VirusTotal v3: получение отчёта о файле по хэшу.

Демо: python vt_api.py --demo
Реальный запрос: задайте VT_API_KEY в окружении, затем python vt_api.py --live.
Ключ не хранится в исходниках и не выводится в отчёт.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import requests

BASE=Path(__file__).resolve().parent
API_URL="https://www.virustotal.com/api/v3/files"
# Хэш тестового файла из учебного материала.
DEFAULT_HASH="44d88612fea8a8f36de82e1278abb02f"

def get_report(url, api_key, file_hash):
    """GET с авторизацией. Иногда API возвращает 401, 404 или 429."""
    response=requests.get(f"{url}/{file_hash}",headers={"x-apikey":api_key,"accept":"application/json"},timeout=15)
    response.raise_for_status()
    payload=response.json()
    stats=payload["data"]["attributes"]["last_analysis_stats"]
    return payload,stats,response.status_code

def start_mock():
    """Локальный mock-сервер: проверяет учебный ключ и выдаёт синтетический JSON."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("x-apikey")!="classroom-demo-key":
                status=401; payload={"error":{"code":"AuthenticationRequired","message":"Mock: неверный учебный ключ"}}
            elif not re.fullmatch(r"/api/v3/files/(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})",self.path):
                status=404; payload={"error":{"code":"NotFoundError","message":"Mock: неизвестный маршрут"}}
            else:
                status=200
                payload={"data":{"type":"file","id":self.path.rsplit("/",1)[-1],
                        "attributes":{"last_analysis_stats":{"malicious":42,"suspicious":1,"harmless":0,"undetected":20,"timeout":0}}},
                        "meta":{"mode":"demo","synthetic":True,"note":"Учебные значения, не результат реального VirusTotal."}}
            raw=json.dumps(payload,ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type","application/json; charset=utf-8")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        def log_message(self,*args):
            pass
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--demo",action="store_true",help="Учебный HTTP mock без внешних запросов (по умолчанию)")
    mode.add_argument("--live",action="store_true",help="Реальный запрос к VirusTotal")
    parser.add_argument("--hash",default=DEFAULT_HASH)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    file_hash=args.hash.strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})",file_hash):
        parser.error("Хэш должен иметь длину 32, 40 или 64 шестнадцатеричных символа")
    server=None
    try:
        if args.live:
            key=os.getenv("VT_API_KEY")
            if not key:
                print("Установите переменную окружения VT_API_KEY.",file=sys.stderr)
                return 1
            url=API_URL; output=args.output or BASE/"vt_response_live.json"
            label="Реальный VirusTotal"
        else:
            server=start_mock(); url=f"http://127.0.0.1:{server.server_port}/api/v3/files"
            key="classroom-demo-key"; output=args.output or BASE/"vt_response_demo.json"
            label="Учебный mock (синтетические данные)"
        payload,stats,status=get_report(url,key,file_hash)
        output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")
        print(f"Режим: {label}\nHTTP: {status}\nХэш: {file_hash}")
        for field in ("malicious","suspicious","harmless","undetected"):
            print(f"{field}: {stats.get(field,0)}")
        print("JSON-ответ:")
        print(json.dumps(payload,ensure_ascii=False,indent=2))
        print(f"Сохранено: {output.name}")
        return 0
    except requests.HTTPError as error:
        code=error.response.status_code
        print(f"HTTP {code}: проверьте ключ, хэш или лимит запросов.",file=sys.stderr)
    except (requests.RequestException,ValueError,KeyError,OSError) as error:
        print(f"Ошибка получения или сохранения отчёта: {type(error).__name__}",file=sys.stderr)
    finally:
        if server:
            server.shutdown(); server.server_close()
    return 1

if __name__=="__main__":
    sys.exit(main())
