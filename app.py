"""
パスワード耐久大会 - Webサーバ
Flask + WebSocket でリアルタイム進捗表示
"""

from flask import Flask, render_template, request, jsonify, Response
from flask_socketio import SocketIO, emit
import json
import os
import threading
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import List, Optional
import time

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
socketio = SocketIO(app)

# データ保存用
DATA_FILE = "teams.json"

@dataclass
class Team:
    name: str
    password: str
    mask: str
    registered_at: str
    cracked: bool = False
    crack_result: Optional[dict] = None


def generate_mask(password: str) -> str:
    """パスワードからマスク(リーク情報)を生成"""
    mask = ""
    for c in password:
        if c.isalpha():
            mask += "a"
        elif c.isdigit():
            mask += "n"
        else:
            mask += "?"
    return mask


def load_teams() -> List[dict]:
    """チームデータを読み込み"""
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


def save_teams(teams: List[dict]):
    """チームデータを保存"""
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(teams, f, ensure_ascii=False, indent=2)


def validate_password(password: str) -> tuple[bool, str]:
    """パスワードのバリデーション"""
    if len(password) != 8:
        return False, "パスワードは8文字である必要があります"
    if not password.isalnum():
        return False, "パスワードは半角英数字のみです"
    # 大文字が含まれているか確認
    if any(c.isupper() for c in password):
        return False, "大文字は使用できません"
    return True, ""


@app.route("/")
def index():
    """トップページ - チーム登録フォーム"""
    return render_template("index.html")


@app.route("/admin")
def admin():
    """管理者ページ - 解析実行"""
    return render_template("admin.html")


@app.route("/api/register", methods=["POST"])
def register_team():
    """チーム登録API"""
    data = request.json
    team_name = data.get("team_name", "").strip()
    password = data.get("password", "").strip()
    
    if not team_name:
        return jsonify({"success": False, "error": "チーム名を入力してください"})
    
    valid, error = validate_password(password)
    if not valid:
        return jsonify({"success": False, "error": error})
    
    teams = load_teams()
    
    # 重複チェック
    if any(t["name"] == team_name for t in teams):
        return jsonify({"success": False, "error": "このチーム名は既に登録されています"})
    
    # マスク生成
    mask = generate_mask(password)
    
    team = {
        "name": team_name,
        "password": password,
        "mask": mask,
        "registered_at": datetime.now().isoformat(),
        "cracked": False,
        "crack_result": None
    }
    
    teams.append(team)
    save_teams(teams)
    
    return jsonify({
        "success": True, 
        "message": f"登録完了！マスク: {mask}",
        "mask": mask
    })


@app.route("/api/teams")
def get_teams():
    """登録チーム一覧を取得（パスワードは非表示）"""
    teams = load_teams()
    # 管理者以外にはパスワードを隠す
    show_password = request.args.get("admin") == "true"
    
    result = []
    for t in teams:
        team_data = {
            "name": t["name"],
            "mask": t["mask"],
            "registered_at": t["registered_at"],
            "cracked": t["cracked"],
            "crack_result": t.get("crack_result")
        }
        if show_password:
            team_data["password"] = t["password"]
        result.append(team_data)
    
    return jsonify(result)


@app.route("/api/teams/<team_name>", methods=["DELETE"])
def delete_team(team_name: str):
    """チーム削除API"""
    teams = load_teams()
    teams = [t for t in teams if t["name"] != team_name]
    save_teams(teams)
    return jsonify({"success": True})


@app.route("/api/clear", methods=["POST"])
def clear_teams():
    """全チーム削除"""
    save_teams([])
    return jsonify({"success": True})


# WebSocket イベント
@socketio.on("connect")
def handle_connect():
    print("クライアント接続")
    emit("connected", {"status": "ok"})


@socketio.on("start_crack")
def handle_start_crack(data):
    """解析開始"""
    team_name = data.get("team_name")
    
    teams = load_teams()
    team = next((t for t in teams if t["name"] == team_name), None)
    
    if not team:
        emit("error", {"message": "チームが見つかりません"})
        return
    
    # 別スレッドで解析実行
    def run_crack():
        from cracker import PasswordCracker, TeamPassword, generate_mask
        
        cracker = PasswordCracker()
        cracker.load_dictionary()
        
        team_pw = TeamPassword(
            team_name=team["name"],
            password=team["password"],
            mask=team["mask"]
        )
        
        # 進捗をWebSocketで送信するためのコールバック設定
        # (実際のcracker.pyを修正して進捗コールバックを追加する必要あり)
        
        socketio.emit("crack_start", {"team": team_name})
        
        result = cracker.crack(team_pw)
        
        # 結果を保存
        teams = load_teams()
        for t in teams:
            if t["name"] == team_name:
                t["cracked"] = True
                t["crack_result"] = {
                    "password": result.password,
                    "phase": result.phase,
                    "time_seconds": result.time_seconds,
                    "attempts": result.attempts
                }
                break
        save_teams(teams)
        
        socketio.emit("crack_complete", {
            "team": team_name,
            "result": {
                "password": result.password,
                "phase": result.phase,
                "time_seconds": result.time_seconds,
                "attempts": result.attempts
            }
        })
    
    thread = threading.Thread(target=run_crack)
    thread.start()


@socketio.on("start_crack_all")
def handle_start_crack_all():
    """全チーム順次解析"""
    def run_all():
        from cracker import PasswordCracker, TeamPassword
        
        cracker = PasswordCracker()
        cracker.load_dictionary()
        
        teams = load_teams()
        results = []
        
        for team in teams:
            if team["cracked"]:
                continue
                
            socketio.emit("crack_start", {"team": team["name"]})
            
            team_pw = TeamPassword(
                team_name=team["name"],
                password=team["password"],
                mask=team["mask"]
            )
            
            result = cracker.crack(team_pw)
            
            result_data = {
                "password": result.password,
                "phase": result.phase,
                "time_seconds": result.time_seconds,
                "attempts": result.attempts
            }
            
            # 保存
            teams_current = load_teams()
            for t in teams_current:
                if t["name"] == team["name"]:
                    t["cracked"] = True
                    t["crack_result"] = result_data
                    break
            save_teams(teams_current)
            
            socketio.emit("crack_complete", {
                "team": team["name"],
                "result": result_data
            })
            
            results.append({
                "team": team["name"],
                "result": result_data
            })
            
            time.sleep(1)  # 少し間を空ける
        
        socketio.emit("all_complete", {"results": results})
    
    thread = threading.Thread(target=run_all)
    thread.start()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("DEBUG", "False").lower() == "true"
    socketio.run(app, host=host, port=port, debug=debug)
