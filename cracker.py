"""
パスワード耐久大会 - 解析エンジン
GPU (Numba CUDA) ベースのブルートフォース + 辞書攻撃
"""

import numpy as np
import math
import time
from typing import Optional, Tuple, List
from dataclasses import dataclass
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.table import Table
from rich import print as rprint

# CUDA利用可能かチェック
CUDA_AVAILABLE = False
try:
    from numba import cuda
    if cuda.is_available():
        CUDA_AVAILABLE = True
        console = Console()
        console.print("[green]✓ CUDA利用可能 - GPU加速が有効です[/green]")
    else:
        console = Console()
        console.print("[yellow]⚠ CUDAデバイスが見つかりません - CPUモードで実行します[/yellow]")
except Exception as e:
    console = Console()
    console.print(f"[yellow]⚠ CUDA初期化エラー - CPUモードで実行します: {e}[/yellow]")

console = Console()

# 文字セット
LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"

@dataclass
class CrackResult:
    """解析結果"""
    password: str
    phase: str  # "dictionary", "pattern", "bruteforce"
    time_seconds: float
    attempts: int

@dataclass 
class TeamPassword:
    """チームのパスワード情報"""
    team_name: str
    password: str
    mask: str  # "aaaannnn" のような形式 (a=alpha, n=number)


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


def load_dictionaries(dict_paths: list = None) -> List[str]:
    """辞書ファイルを読み込み"""
    if dict_paths is None:
        dict_paths = ["dictionaries/custom.txt"]
    
    words = set()
    
    for path in dict_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    word = line.strip().lower()
                    # コメント行をスキップ
                    if word.startswith("#"):
                        continue
                    # 8文字の英数字のみ
                    if len(word) == 8 and word.isalnum() and not any(c.isupper() for c in word):
                        words.add(word)
            console.print(f"[green]辞書読み込み: {path} ({len(words)}語)[/green]")
        except FileNotFoundError:
            console.print(f"[yellow]辞書が見つかりません: {path}[/yellow]")
    
    return list(words)


def generate_common_patterns(mask: str) -> List[str]:
    """よくあるパターンを生成（スマート探索用）"""
    patterns = []

    # マスクに基づいてパターン生成
    alpha_count = mask.count("a")
    num_count = mask.count("n")

    # 生年月日パターン (2000-2010年生まれ想定)
    if num_count >= 8:
        for year in range(2000, 2012):
            for month in range(1, 13):
                for day in range(1, 32):
                    patterns.append(f"{year}{month:02d}{day:02d}")

    # よくある数字パターン
    common_numbers = [
        "12345678", "11111111", "00000000", "87654321",
        "11223344", "12341234", "11112222", "22221111",
        "19283746", "01234567", "98765432", "13572468",
    ]

    # よくある英字パターン
    common_words = [
        "password", "qwertyui", "asdfghjk", "zxcvbnmm",
        "abcdefgh", "aaaaaaaa", "testtest", "adminadm",
        "useruser", "loginlog", "welcomee", "letmein1",
    ]

    # キーボード配列
    keyboard_patterns = [
        "qwertyui", "asdfghjk", "zxcvbnmm", "qazwsxed",
        "1qaz2wsx", "qwer1234", "asdf1234", "zxcv1234",
    ]

    # === 新規追加: スマートパターン ===

    # 1. 繰り返し文字パターン（aaaa, zzzz など）
    for char in LOWERCASE + DIGITS:
        patterns.append(char * 8)

    # 2. 2文字繰り返し（abababab, z1z1z1z1 など）
    for c1 in LOWERCASE + DIGITS:
        for c2 in LOWERCASE + DIGITS:
            if c1 != c2:
                patterns.append((c1 + c2) * 4)

    # 3. 境界値パターン（aaa...zzz, zzz...aaa など）
    boundary_chars = ['a', 'z', '0', '9']
    for c1 in boundary_chars:
        for c2 in boundary_chars:
            for split in [1, 2, 3, 4, 5, 6, 7]:
                patterns.append(c1 * split + c2 * (8 - split))

    # 4. 回文パターン（abccbaXX など）
    for length in [2, 3, 4]:
        import itertools
        chars = list(LOWERCASE[:10])  # a-j のみで生成（計算量削減）
        for combo in itertools.product(chars, repeat=length):
            half = ''.join(combo)
            palindrome = half + half[::-1]
            if len(palindrome) <= 8:
                # パディング
                for pad_char in ['a', 'z', '0', '9']:
                    padded = palindrome + pad_char * (8 - len(palindrome))
                    patterns.append(padded)

    # 5. 昇順・降順パターン
    patterns.extend([
        "abcdefgh", "hgfedcba", "zyxwvuts", "stuvwxyz",
        "01234567", "76543210", "89012345", "54321098"
    ])

    # 6. 対称パターン（zzzaazzz のような中央対称）
    for c_outer in LOWERCASE + DIGITS:
        for c_inner in LOWERCASE + DIGITS:
            if c_outer != c_inner:
                patterns.append(c_outer * 3 + c_inner * 2 + c_outer * 3)
                patterns.append(c_outer * 2 + c_inner * 4 + c_outer * 2)
                patterns.append(c_outer * 1 + c_inner * 6 + c_outer * 1)

    # マスクにフィットするものだけ追加
    valid_patterns = []
    for p in patterns:
        if len(p) == 8 and matches_mask(p, mask):
            valid_patterns.append(p)

    return list(set(valid_patterns))


def matches_mask(candidate: str, mask: str) -> bool:
    """候補がマスクにマッチするか確認"""
    if len(candidate) != len(mask):
        return False
    for c, m in zip(candidate, mask):
        if m == "a" and not c.isalpha():
            return False
        if m == "n" and not c.isdigit():
            return False
    return True


# CUDA カーネル (CUDA利用可能な場合のみ)
if CUDA_AVAILABLE:
    @cuda.jit
    def bruteforce_kernel(target_bytes, charset_bytes, charset_len, positions,
                          pos_charsets, pos_charset_lens, start_idx, result, found):
        """
        GPUブルートフォースカーネル
        positions: 各位置のオフセット
        pos_charsets: 各位置の文字セット
        pos_charset_lens: 各位置の文字セット長
        """
        idx = cuda.grid(1)

        if found[0] == 1:
            return

        total_idx = start_idx + idx

        # インデックスからパスワード候補を生成
        candidate = cuda.local.array(8, dtype=np.uint8)
        temp_idx = total_idx

        for i in range(7, -1, -1):
            char_len = pos_charset_lens[i]
            if char_len == 0:
                return
            char_idx = temp_idx % char_len
            temp_idx //= char_len

            # 該当位置の文字セットから文字を取得
            offset = positions[i]
            candidate[i] = pos_charsets[offset + char_idx]

        # 比較
        match = True
        for i in range(8):
            if candidate[i] != target_bytes[i]:
                match = False
                break

        if match:
            found[0] = 1
            for i in range(8):
                result[i] = candidate[i]


def generate_candidate_from_index(idx: int, pos_charsets_list: List[str]) -> str:
    """インデックスからパスワード候補を生成（CPU用）"""
    candidate = []
    temp_idx = idx

    for i in range(7, -1, -1):
        charset = pos_charsets_list[i]
        char_idx = temp_idx % len(charset)
        temp_idx //= len(charset)
        candidate.append(charset[char_idx])

    return "".join(reversed(candidate))


class PasswordCracker:
    """パスワード解析クラス"""
    
    def __init__(self):
        self.dictionary = []
        self.total_attempts = 0
        
    def load_dictionary(self, dict_paths: list = None):
        """辞書を読み込み"""
        self.dictionary = load_dictionaries(dict_paths)
        console.print(f"[green]辞書読み込み完了: 合計{len(self.dictionary)}語[/green]")
    
    def crack(self, team: TeamPassword) -> CrackResult:
        """パスワードを解析"""
        console.print(Panel(f"[bold blue]チーム: {team.team_name}[/bold blue]\n"
                           f"マスク: {team.mask} (リーク情報)", 
                           title="解析開始"))
        
        start_time = time.time()
        self.total_attempts = 0
        
        # Phase 1: 辞書攻撃
        result = self._dictionary_attack(team)
        if result:
            return result
        
        # Phase 2: よくあるパターン
        result = self._pattern_attack(team)
        if result:
            return result
        
        # Phase 3: GPUブルートフォース
        result = self._gpu_bruteforce(team)
        if result:
            return result
        
        # 見つからなかった場合 (理論上ここには来ない)
        elapsed = time.time() - start_time
        return CrackResult(
            password="NOT_FOUND",
            phase="failed",
            time_seconds=elapsed,
            attempts=self.total_attempts
        )
    
    def _dictionary_attack(self, team: TeamPassword) -> Optional[CrackResult]:
        """辞書攻撃"""
        start_time = time.time()
        
        # マスクにマッチする辞書語のみフィルタ
        candidates = [w for w in self.dictionary if matches_mask(w, team.mask)]
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Phase 1: 辞書攻撃[/cyan]"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("辞書", total=len(candidates))
            
            for word in candidates:
                self.total_attempts += 1
                progress.update(task, advance=1)
                
                if word == team.password:
                    elapsed = time.time() - start_time
                    console.print(f"[bold green]✓ 辞書攻撃で発見![/bold green]")
                    return CrackResult(
                        password=word,
                        phase="dictionary",
                        time_seconds=elapsed,
                        attempts=self.total_attempts
                    )
        
        console.print(f"[yellow]辞書攻撃: 該当なし ({len(candidates)}語試行)[/yellow]")
        return None
    
    def _pattern_attack(self, team: TeamPassword) -> Optional[CrackResult]:
        """よくあるパターン攻撃"""
        start_time = time.time()
        patterns = generate_common_patterns(team.mask)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Phase 2: パターン攻撃[/cyan]"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("パターン", total=len(patterns))
            
            for pattern in patterns:
                self.total_attempts += 1
                progress.update(task, advance=1)
                
                if pattern == team.password:
                    elapsed = time.time() - start_time
                    console.print(f"[bold green]✓ パターン攻撃で発見![/bold green]")
                    return CrackResult(
                        password=pattern,
                        phase="pattern",
                        time_seconds=elapsed,
                        attempts=self.total_attempts
                    )
        
        console.print(f"[yellow]パターン攻撃: 該当なし ({len(patterns)}パターン試行)[/yellow]")
        return None

    def _cpu_bruteforce(self, team: TeamPassword) -> Optional[CrackResult]:
        """CPUブルートフォース攻撃（多方向探索）"""
        import random
        start_time = time.time()

        # マスクに基づいて各位置の文字セットを決定
        pos_charsets_list = []
        total_space = 1

        for m in team.mask:
            if m == "a":
                pos_charsets_list.append(LOWERCASE)
                total_space *= 26
            elif m == "n":
                pos_charsets_list.append(DIGITS)
                total_space *= 10
            else:
                pos_charsets_list.append(LOWERCASE + DIGITS)
                total_space *= 36

        console.print(f"[cyan]Phase 3: スマートブルートフォース（多方向探索）[/cyan]")
        console.print(f"探索空間: {total_space:,} 通り")

        # 探索戦略: 前方、後方、ランダムを交互に
        forward_idx = 0
        backward_idx = total_space - 1
        batch_size = 10000
        random_sample_size = 5000
        total_checked = 0

        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]スマート探索中[/cyan]"),
            BarColumn(),
            TextColumn("{task.percentage:>3.1f}%"),
            TextColumn("({task.completed:,}/{task.total:,})"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("ブルートフォース", total=total_space)

            while total_checked < total_space:
                # 戦略1: 前方から探索
                for _ in range(batch_size):
                    if forward_idx >= total_space:
                        break

                    candidate = generate_candidate_from_index(forward_idx, pos_charsets_list)
                    self.total_attempts += 1
                    total_checked += 1

                    if candidate == team.password:
                        elapsed = time.time() - start_time
                        console.print(f"[bold green]✓ 前方探索で発見! (位置: {forward_idx:,})[/bold green]")
                        return CrackResult(
                            password=candidate,
                            phase="bruteforce",
                            time_seconds=elapsed,
                            attempts=self.total_attempts
                        )

                    forward_idx += 1

                # 戦略2: 後方から探索
                for _ in range(batch_size):
                    if backward_idx < forward_idx:
                        break

                    candidate = generate_candidate_from_index(backward_idx, pos_charsets_list)
                    self.total_attempts += 1
                    total_checked += 1

                    if candidate == team.password:
                        elapsed = time.time() - start_time
                        console.print(f"[bold green]✓ 後方探索で発見! (位置: {backward_idx:,})[/bold green]")
                        return CrackResult(
                            password=candidate,
                            phase="bruteforce",
                            time_seconds=elapsed,
                            attempts=self.total_attempts
                        )

                    backward_idx -= 1

                # 戦略3: ランダムサンプリング（重複の可能性あり）
                for _ in range(random_sample_size):
                    if total_checked >= total_space:
                        break

                    rand_idx = random.randint(forward_idx, max(forward_idx, backward_idx))

                    candidate = generate_candidate_from_index(rand_idx, pos_charsets_list)
                    self.total_attempts += 1

                    if candidate == team.password:
                        elapsed = time.time() - start_time
                        console.print(f"[bold green]✓ ランダム探索で発見! (位置: {rand_idx:,})[/bold green]")
                        return CrackResult(
                            password=candidate,
                            phase="bruteforce",
                            time_seconds=elapsed,
                            attempts=self.total_attempts
                        )

                # 進捗更新
                progress.update(task, completed=total_checked)

                # 探索完了チェック
                if forward_idx >= backward_idx:
                    # 残りの部分を前方から探索
                    while forward_idx < total_space:
                        candidate = generate_candidate_from_index(forward_idx, pos_charsets_list)
                        self.total_attempts += 1
                        total_checked += 1

                        if candidate == team.password:
                            elapsed = time.time() - start_time
                            console.print(f"[bold green]✓ 最終探索で発見! (位置: {forward_idx:,})[/bold green]")
                            return CrackResult(
                                password=candidate,
                                phase="bruteforce",
                                time_seconds=elapsed,
                                attempts=self.total_attempts
                            )

                        forward_idx += 1

                        if forward_idx % 10000 == 0:
                            progress.update(task, completed=total_checked)
                    break

            progress.update(task, completed=total_space)

        return None

    def _gpu_bruteforce(self, team: TeamPassword) -> Optional[CrackResult]:
        """GPUブルートフォース攻撃（CUDA利用不可時はCPUにフォールバック）"""
        # CUDAが利用できない場合はCPUブルートフォースにフォールバック
        if not CUDA_AVAILABLE:
            console.print("[yellow]⚠ CUDAが利用できません - CPUモードにフォールバックします[/yellow]")
            return self._cpu_bruteforce(team)

        start_time = time.time()

        # マスクに基づいて各位置の文字セットを決定
        pos_charsets_list = []
        total_space = 1

        for m in team.mask:
            if m == "a":
                pos_charsets_list.append(LOWERCASE)
                total_space *= 26
            elif m == "n":
                pos_charsets_list.append(DIGITS)
                total_space *= 10
            else:
                pos_charsets_list.append(LOWERCASE + DIGITS)
                total_space *= 36

        console.print(f"[cyan]Phase 3: GPUスマートブルートフォース（多方向探索）[/cyan]")
        console.print(f"探索空間: {total_space:,} 通り")

        # GPU用データ準備
        target_bytes = np.array([ord(c) for c in team.password], dtype=np.uint8)

        # 各位置の文字セットを連結した配列と、各位置のオフセット
        all_chars = "".join(pos_charsets_list)
        charset_bytes = np.array([ord(c) for c in all_chars], dtype=np.uint8)

        positions = np.zeros(8, dtype=np.int32)
        pos_charset_lens = np.zeros(8, dtype=np.int32)
        offset = 0
        for i, cs in enumerate(pos_charsets_list):
            positions[i] = offset
            pos_charset_lens[i] = len(cs)
            offset += len(cs)

        # GPU転送
        d_target = cuda.to_device(target_bytes)
        d_charset = cuda.to_device(charset_bytes)
        d_positions = cuda.to_device(positions)
        d_pos_charsets = cuda.to_device(charset_bytes)
        d_pos_charset_lens = cuda.to_device(pos_charset_lens)
        d_result = cuda.to_device(np.zeros(8, dtype=np.uint8))
        d_found = cuda.to_device(np.zeros(1, dtype=np.int32))

        # カーネル設定
        threads_per_block = 256
        blocks_per_grid = 1024
        batch_size = threads_per_block * blocks_per_grid

        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]GPUスマート探索中[/cyan]"),
            BarColumn(),
            TextColumn("{task.percentage:>3.1f}%"),
            TextColumn("({task.completed:,}/{task.total:,})"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("ブルートフォース", total=total_space)

            forward_idx = 0
            backward_idx = max(0, total_space - batch_size)
            direction = 0  # 0: forward, 1: backward
            total_checked = 0

            # 全空間を探索するまでループ
            while total_checked < total_space:
                # 前方と後方を交互に探索
                if direction == 0 and forward_idx < total_space:
                    search_idx = forward_idx
                    forward_idx += batch_size
                elif direction == 1 and backward_idx >= 0 and backward_idx < total_space:
                    search_idx = backward_idx
                    backward_idx -= batch_size
                else:
                    # 片方が終了したら、もう片方を続ける
                    direction = 1 - direction
                    continue

                # 範囲チェック
                actual_batch = min(batch_size, total_space - search_idx)
                if actual_batch <= 0:
                    direction = 1 - direction
                    continue

                bruteforce_kernel[blocks_per_grid, threads_per_block](
                    d_target, d_charset, len(all_chars), d_positions,
                    d_pos_charsets, d_pos_charset_lens, search_idx, d_result, d_found
                )
                cuda.synchronize()

                # 発見チェック
                found = d_found.copy_to_host()
                if found[0] == 1:
                    result_bytes = d_result.copy_to_host()
                    found_password = "".join(chr(b) for b in result_bytes)
                    elapsed = time.time() - start_time
                    self.total_attempts += total_checked + actual_batch

                    direction_name = "前方" if direction == 0 else "後方"
                    console.print(f"[bold green]✓ GPU{direction_name}探索で発見! (位置: {search_idx:,})[/bold green]")
                    return CrackResult(
                        password=found_password,
                        phase="bruteforce",
                        time_seconds=elapsed,
                        attempts=self.total_attempts
                    )

                total_checked += actual_batch
                self.total_attempts += actual_batch
                progress.update(task, completed=total_checked)

                # 方向を切り替え
                direction = 1 - direction

                # 両方向とも終了チェック
                if forward_idx >= total_space and backward_idx < 0:
                    break

        return None


def display_result(team: TeamPassword, result: CrackResult):
    """結果を表示"""
    table = Table(title=f"[bold]解析結果: {team.team_name}[/bold]")
    table.add_column("項目", style="cyan")
    table.add_column("値", style="green")
    
    table.add_row("パスワード", result.password)
    table.add_row("発見フェーズ", result.phase)
    table.add_row("解析時間", f"{result.time_seconds:.3f} 秒")
    table.add_row("試行回数", f"{result.attempts:,}")
    table.add_row("マスク", team.mask)
    
    # 評価
    if result.phase == "dictionary":
        rating = "★☆☆☆☆ 非常に弱い (辞書攻撃で即座に解読)"
    elif result.phase == "pattern":
        rating = "★★☆☆☆ 弱い (よくあるパターンで解読)"
    elif result.time_seconds < 1:
        rating = "★★★☆☆ 普通 (1秒未満で解読)"
    elif result.time_seconds < 60:
        rating = "★★★★☆ 強い (1分未満で解読)"
    else:
        rating = "★★★★★ 非常に強い (1分以上耐久)"
    
    table.add_row("評価", rating)
    
    console.print(table)


# テスト用
if __name__ == "__main__":
    cracker = PasswordCracker()
    cracker.load_dictionary()
    
    # テストチーム
    test_teams = [
        TeamPassword("テストチームA", "password", ""),
        TeamPassword("テストチームB", "abc12345", ""),
        TeamPassword("テストチームC", "xk7m2pqr", ""),
    ]
    
    for team in test_teams:
        team.mask = generate_mask(team.password)
        result = cracker.crack(team)
        display_result(team, result)
        console.print("\n" + "="*50 + "\n")
