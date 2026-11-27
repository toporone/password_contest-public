#!/usr/bin/env python3
"""
パスワード耐久大会 - CLI版
WebサーバなしでCLIから直接解析を実行
"""

import argparse
from cracker import PasswordCracker, TeamPassword, generate_mask, display_result
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

console = Console()

def main():
    parser = argparse.ArgumentParser(description="パスワード耐久大会 - CLI版")
    parser.add_argument("--password", "-p", help="大会用に作った架空のパスワード")
    parser.add_argument("--team", "-t", default="テスト", help="チーム名")
    parser.add_argument("--dict-custom", default="dictionaries/custom.txt", help="カスタム辞書のパス")
    parser.add_argument("--dict-extra", "--dict-rockyou", help="追加の辞書ファイルのパス")
    parser.add_argument("--interactive", "-i", action="store_true", help="対話モード")
    
    args = parser.parse_args()
    
    # 解析エンジン初期化
    cracker = PasswordCracker()
    dictionary_paths = [args.dict_custom]
    if args.dict_extra:
        dictionary_paths.append(args.dict_extra)
    cracker.load_dictionary(dictionary_paths)
    
    if args.interactive:
        interactive_mode(cracker)
    elif args.password:
        single_crack(cracker, args.team, args.password)
    else:
        parser.print_help()


def single_crack(cracker: PasswordCracker, team_name: str, password: str):
    """単一パスワードの解析"""
    # バリデーション
    if len(password) != 8:
        console.print("[red]エラー: パスワードは8文字である必要があります[/red]")
        return
    if not password.isalnum():
        console.print("[red]エラー: パスワードは半角英数字のみです[/red]")
        return
    if any(c.isupper() for c in password):
        console.print("[red]エラー: 大文字は使用できません[/red]")
        return
    
    mask = generate_mask(password)
    team = TeamPassword(team_name, password, mask)
    
    result = cracker.crack(team)
    display_result(team, result)


def interactive_mode(cracker: PasswordCracker):
    """対話モード"""
    console.print("\n[bold cyan]🔐 パスワード耐久大会 - 対話モード[/bold cyan]\n")
    console.print("コマンド: [green]crack[/green] パスワード解析, [green]quit[/green] 終了\n")
    
    results = []
    
    while True:
        try:
            command = Prompt.ask("[cyan]コマンド[/cyan]", default="crack")
            
            if command.lower() in ["quit", "exit", "q"]:
                break
            
            if command.lower() == "crack":
                team_name = Prompt.ask("チーム名")
                password = Prompt.ask("パスワード（8文字）", password=True)
                
                # バリデーション
                if len(password) != 8:
                    console.print("[red]エラー: パスワードは8文字である必要があります[/red]")
                    continue
                if not password.isalnum():
                    console.print("[red]エラー: パスワードは半角英数字のみです[/red]")
                    continue
                if any(c.isupper() for c in password):
                    console.print("[red]エラー: 大文字は使用できません[/red]")
                    continue
                
                mask = generate_mask(password)
                team = TeamPassword(team_name, password, mask)
                
                result = cracker.crack(team)
                display_result(team, result)
                
                results.append({
                    "team": team_name,
                    "password": password,
                    "result": result
                })
                
                console.print("\n")
            
            elif command.lower() == "ranking":
                show_ranking(results)
            
            else:
                console.print(f"[yellow]不明なコマンド: {command}[/yellow]")
        
        except KeyboardInterrupt:
            console.print("\n[yellow]中断されました[/yellow]")
            break
    
    # 終了時にランキング表示
    if results:
        console.print("\n[bold]最終ランキング[/bold]")
        show_ranking(results)


def show_ranking(results):
    """ランキング表示"""
    if not results:
        console.print("[yellow]結果がありません[/yellow]")
        return
    
    # 耐久時間でソート（長い順）
    sorted_results = sorted(results, key=lambda x: x["result"].time_seconds, reverse=True)
    
    table = Table(title="🏆 ランキング")
    table.add_column("順位", style="cyan")
    table.add_column("チーム", style="white")
    table.add_column("耐久時間", style="green")
    table.add_column("試行回数", style="yellow")
    table.add_column("フェーズ", style="magenta")
    table.add_column("評価", style="red")
    
    for i, r in enumerate(sorted_results):
        result = r["result"]
        
        if result.phase == "dictionary":
            rating = "★☆☆☆☆"
        elif result.phase == "pattern":
            rating = "★★☆☆☆"
        elif result.time_seconds < 1:
            rating = "★★★☆☆"
        elif result.time_seconds < 60:
            rating = "★★★★☆"
        else:
            rating = "★★★★★"
        
        rank_style = ""
        if i == 0:
            rank_style = "[bold gold1]"
        elif i == 1:
            rank_style = "[bold grey70]"
        elif i == 2:
            rank_style = "[bold orange3]"
        
        table.add_row(
            f"{rank_style}{i+1}位",
            r["team"],
            f"{result.time_seconds:.3f}秒",
            f"{result.attempts:,}",
            result.phase,
            rating
        )
    
    console.print(table)


if __name__ == "__main__":
    main()
