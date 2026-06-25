#!/usr/bin/env python3

"""
CopyFail 修复后 AF_ALG/authencesn 回归测试脚本。

测试目标：
1. 确认已打补丁内核仍然支持 authencesn(hmac(sha256),cbc(aes))。
2. 确认普通 AF_ALG 内存输入路径可以正常加密和解密。
3. 确认 splice() 输入路径可以正常解密，这正是 CopyFail 修复重点涉及的数据路径。
4. 确认认证失败时，作为输入源的只读临时文件可见内容不会被修改。

该脚本不会尝试修改 setuid 文件，也不包含提权 payload；它只使用临时文件验证功能回归。
"""

import argparse
import errno
import hashlib
import os
import socket
import struct
import sys
import tempfile


# CopyFail 利用的关键 AEAD 算法。这里直接测试同一个算法，避免只验证普通 AEAD。
ALG_NAME = "authencesn(hmac(sha256),cbc(aes))"

# authsize 设为 4，与公开 PoC 中常见配置一致，也能覆盖 authencesn 的 Tag 处理路径。
AUTH_SIZE = 4

# 底层加密算法是 CBC(AES)，明文长度必须按 AES 块大小对齐。
BLOCK_SIZE = 16

# authencesn(auth, enc) 的 key 格式包含 authenc 头部和具体算法 key。
# 这里使用固定测试 key，目的只是生成一组自洽的加密/解密输入。
KEY = bytes.fromhex("08 00 01 00 00 00 00 10" + "00" * 32)

# IV 长度为 AES 块大小。测试不关注随机性，只要求加密和解密使用同一 IV。
IV = b"\x00" * 16

# AAD 前 8 字节用于覆盖 authencesn 的 ESN 序列号重排逻辑。
AAD = bytes.fromhex("11 22 33 44 55 66 77 88")

# authencesn 的 ESN 逻辑会读取 AAD 前 8 字节，关联数据长度与 AAD 自动保持一致。
ASSOC_LEN = len(AAD)

# 固定明文用于功能回归，后续补零到 CBC 块大小。
PLAINTEXT = b"CopyFail patched authencesn regression test"
PLAINTEXT += b"\x00" * ((BLOCK_SIZE - len(PLAINTEXT) % BLOCK_SIZE) % BLOCK_SIZE)

# 不同 Python 版本暴露的 AF_ALG 常量可能不完整，缺失时使用 Linux uapi 中的数值。
SOL_ALG = getattr(socket, "SOL_ALG", 279)
ALG_SET_KEY = getattr(socket, "ALG_SET_KEY", 1)
ALG_SET_IV = getattr(socket, "ALG_SET_IV", 2)
ALG_SET_OP = getattr(socket, "ALG_SET_OP", 3)
ALG_SET_AEAD_ASSOCLEN = getattr(socket, "ALG_SET_AEAD_ASSOCLEN", 4)
ALG_SET_AEAD_AUTHSIZE = getattr(socket, "ALG_SET_AEAD_AUTHSIZE", 5)
ALG_OP_DECRYPT = getattr(socket, "ALG_OP_DECRYPT", 0)
ALG_OP_ENCRYPT = getattr(socket, "ALG_OP_ENCRYPT", 1)


class TestFailure(RuntimeError):
    """用于区分测试断言失败和普通 Python 异常。"""

    pass


def log_ok(message):
    """输出通过信息，便于在目标主机日志中定位每个测试阶段。"""
    print(f"[通过] {message}")


def log_step(message):
    """输出当前测试步骤。"""
    print(f"[测试] {message}")


def require_linux_afalg():
    """检查脚本运行环境是否具备执行 AF_ALG/splice 回归测试的基本条件。"""

    if not sys.platform.startswith("linux"):
        raise TestFailure("当前不是 Linux 环境，AF_ALG/authencesn 回归测试无法运行")
    if not hasattr(socket, "AF_ALG"):
        raise TestFailure("当前 Python 不支持 socket.AF_ALG")
    if not hasattr(os, "splice"):
        raise TestFailure("当前 Python 不支持 os.splice，需要 Python 3.10+")


def alg_sock():
    """创建并配置一个 AF_ALG AEAD socket。

    返回的是监听/父 socket，后续每次具体操作都通过 accept() 得到 request socket。
    如果算法不存在或 algif_aead 未启用，这里会给出更明确的测试失败原因。
    """

    sock = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        sock.bind(("aead", ALG_NAME))
        sock.setsockopt(SOL_ALG, ALG_SET_KEY, KEY)
        sock.setsockopt(SOL_ALG, ALG_SET_AEAD_AUTHSIZE, struct.pack("I", AUTH_SIZE))
        return sock
    except OSError as exc:
        sock.close()
        if exc.errno in (errno.ENOENT, errno.ENODEV, errno.EOPNOTSUPP, errno.EINVAL):
            raise TestFailure(f"内核不支持 {ALG_NAME} 或 algif_aead 未启用: {exc}") from exc
        raise


def control_messages(op):
    """生成一次 AEAD 操作所需的 sendmsg 控制消息。

    op 决定本次操作是加密还是解密；IV 和 AAD 长度必须随每次请求一起传给内核。
    """

    return [
        (SOL_ALG, ALG_SET_OP, struct.pack("I", op)),
        (SOL_ALG, ALG_SET_IV, struct.pack("I", len(IV)) + IV),
        (SOL_ALG, ALG_SET_AEAD_ASSOCLEN, struct.pack("I", ASSOC_LEN)),
    ]


def alg_operation_memory(op, payload, expected_len):
    """使用普通内存 buffer 作为输入执行一次 AF_ALG 操作。

    这个路径不经过 splice()，用于先确认 authencesn 算法本身的加密/解密功能正常。
    """

    with alg_sock() as sock:
        with sock.accept()[0] as conn:
            conn.sendmsg([payload], control_messages(op))
            result = conn.recv(expected_len)
    if len(result) != expected_len:
        raise TestFailure(f"AF_ALG 返回长度异常，期望 {expected_len}，实际 {len(result)}")
    return result


def splice_exact(src_fd, dst_fd, count):
    """通过 pipe 将 src_fd 的指定字节数完整 splice 到 dst_fd。

    CopyFail 的关键输入路径就是 file -> pipe -> AF_ALG request socket。
    这里显式检查每一步是否推进，避免异常 fd 行为导致死循环或静默少传数据。
    """

    pipe_r, pipe_w = os.pipe()
    try:
        remaining = count
        while remaining:
            moved = os.splice(src_fd, pipe_w, remaining)
            if moved == 0:
                raise TestFailure("splice 读取到 EOF，输入长度不足")

            sent = 0
            while sent < moved:
                chunk = os.splice(pipe_r, dst_fd, moved - sent)
                if chunk == 0:
                    raise TestFailure("splice 写入到目标 fd 时没有推进")
                sent += chunk

            remaining -= moved
    finally:
        os.close(pipe_r)
        os.close(pipe_w)


def alg_decrypt_with_splice(aad, path, offset, count, expected_len):
    """使用 sendmsg 发送 AAD，再用 splice() 发送 CT || Tag 并触发 AEAD 解密。

    修复后的 algif_aead 会把 splice 进入的 TX SGL 作为 source，把 recv buffer
    作为 destination。这个函数专门覆盖该 out-of-place 数据流。
    """

    with alg_sock() as sock:
        with sock.accept()[0] as conn:
            # MSG_MORE 表示 AEAD 输入还没结束，后续 splice 的文件内容会继续接到本次请求。
            conn.sendmsg([aad], control_messages(ALG_OP_DECRYPT), socket.MSG_MORE)
            with open(path, "rb", buffering=0) as src:
                src.seek(offset)
                splice_exact(src.fileno(), conn.fileno(), count)
            result = conn.recv(expected_len)
    if len(result) != expected_len:
        raise TestFailure(f"splice 解密返回长度异常，期望 {expected_len}，实际 {len(result)}")
    return result


def sha256_file(path):
    """计算文件可见内容的 SHA-256，用于检查失败解密后源文件是否发生变化。"""

    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_temp_file(data):
    """写入临时测试文件并改成只读。

    只读属性用于贴近 CopyFail 中“可读但不应可写的源文件”语义。
    """

    tmp = tempfile.NamedTemporaryFile(prefix="copyfail-authencesn-", delete=False)
    try:
        tmp.write(data)
        return tmp.name
    finally:
        tmp.close()
        os.chmod(tmp.name, 0o444)


def cleanup_temp(path, keep_temp):
    """清理临时文件；排查问题时可通过 --keep-temp 保留现场。"""

    if keep_temp:
        print(f"[保留] 临时文件: {path}")
        return
    try:
        os.chmod(path, 0o600)
        os.unlink(path)
    except FileNotFoundError:
        pass


def test_memory_roundtrip():
    """测试纯内存输入下 authencesn 能否完成加密和解密回环。"""

    log_step("纯内存 AF_ALG 加密/解密回归")

    # AEAD 加密输入为 AAD || 明文，输出预期为 AAD || 密文 || Tag。
    payload = AAD + PLAINTEXT
    sealed = alg_operation_memory(ALG_OP_ENCRYPT, payload, len(payload) + AUTH_SIZE)
    if sealed[:ASSOC_LEN] != AAD:
        raise TestFailure("加密结果中的 AAD 与输入不一致")

    # AEAD 解密输入为 AAD || 密文 || Tag，输出预期恢复为 AAD || 明文。
    opened = alg_operation_memory(ALG_OP_DECRYPT, sealed, len(payload))
    if opened != payload:
        raise TestFailure("纯内存解密结果与原始明文不一致")

    log_ok("authencesn 纯内存加密和解密正常")
    return sealed


def test_splice_decrypt(sealed, keep_temp):
    """测试 splice() 输入路径下 authencesn 解密是否仍然正常。"""

    log_step("splice 输入路径解密回归")
    path = write_temp_file(sealed)
    try:
        # AAD 通过 sendmsg 进入，CT || Tag 通过只读文件 splice 进入。
        # 这会覆盖 CopyFail 修复涉及的 TX scatterlist source 路径。
        opened = alg_decrypt_with_splice(
            AAD,
            path,
            ASSOC_LEN,
            len(sealed) - ASSOC_LEN,
            len(AAD + PLAINTEXT),
        )
        if opened != AAD + PLAINTEXT:
            raise TestFailure("splice 解密结果与原始明文不一致")
        log_ok("splice 输入路径解密正常")
    finally:
        cleanup_temp(path, keep_temp)


def test_failed_decrypt_does_not_change_source(sealed, keep_temp):
    """测试认证失败时 splice 源文件的可见内容不会被改变。"""

    log_step("认证失败时源文件内容保持不变")
    bad = bytearray(sealed)

    # 翻转 Tag 的最后一位，确保认证必然失败，同时保留输入长度和布局不变。
    bad[-1] ^= 0xFF
    path = write_temp_file(bytes(bad))
    before = sha256_file(path)

    try:
        try:
            alg_decrypt_with_splice(AAD, path, ASSOC_LEN, len(bad) - ASSOC_LEN, len(AAD + PLAINTEXT))
        except OSError as exc:
            # AEAD 认证失败通常会在 recv 阶段以 OSError 形式暴露。
            if exc.errno != errno.EBADMSG:
                raise TestFailure(
                    f"损坏 Tag 后返回了非认证失败错误: errno={exc.errno}, 错误={exc}"
                ) from exc
            log_ok(f"认证失败按预期返回错误: errno={exc.errno}")
        else:
            raise TestFailure("损坏 Tag 后解密仍然成功，认证检查异常")

        # 修复后的内核即使走到 authencesn 的失败路径，也不应修改 splice 源文件内容。
        after = sha256_file(path)
        if after != before:
            raise TestFailure("认证失败后源文件可见内容发生变化，疑似 page cache 被污染")
        log_ok("认证失败后源文件内容未变化")
    finally:
        cleanup_temp(path, keep_temp)


def main():
    """命令行入口，按从基础能力到修复相关路径的顺序执行所有测试。"""

    parser = argparse.ArgumentParser(
        description="测试 CopyFail 修复后 AF_ALG authencesn 的功能回归和 splice 输入路径"
    )
    parser.add_argument("--keep-temp", action="store_true", help="保留临时测试文件，便于排查失败现场")
    args = parser.parse_args()

    require_linux_afalg()
    log_step(f"探测内核算法: {ALG_NAME}")

    # 单独创建一次 socket，提前暴露算法缺失、模块未加载或权限策略阻止的问题。
    with alg_sock():
        pass
    log_ok("AF_ALG/authencesn 环境可用")

    sealed = test_memory_roundtrip()
    test_splice_decrypt(sealed, args.keep_temp)
    test_failed_decrypt_does_not_change_source(sealed, args.keep_temp)
    print("[完成] 所有 CopyFail 修复后 authencesn 回归测试均通过")


if __name__ == "__main__":
    try:
        main()
    except TestFailure as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        sys.exit(1)
