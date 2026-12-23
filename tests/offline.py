"""인터넷 없이 실행해 보기(A12). Landlock으로 이 프로세스와 모든 자식의 TCP 접속을 막은 뒤 명령을 실행한다. sudo가 필요 없다(커널 6.7+).
시험 서버가 쓰는 임시 포트(32768~60999)만 열어 둔다. UDP는 막지 못하지만 점검기와 DB 내려받기는 모두 TCP(443)다.
실행: .venv/bin/python tests/offline.py .venv/bin/python -m pytest tests/test_e2e.py tests/test_browser.py"""
import ctypes
import os
import socket
import struct
import sys

CREATE, ADD, RESTRICT, NET_PORT, CONNECT_TCP = 444, 445, 446, 2, 1 << 1
libc = ctypes.CDLL(None, use_errno=True)


def call(*a):
    r = libc.syscall(*a)
    if r < 0:
        sys.exit(f"Landlock을 쓸 수 없음: {os.strerror(ctypes.get_errno())}")
    return r


if call(CREATE, None, 0, 1) < 4:
    sys.exit("이 커널의 Landlock은 네트워크를 막지 못함(ABI 4 이상 필요)")
attr = struct.pack("QQ", 0, CONNECT_TCP)
fd = call(CREATE, attr, len(attr), 0)
for port in range(32768, 61000):
    call(ADD, fd, NET_PORT, struct.pack("QQ", CONNECT_TCP, port), 0)
libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
call(RESTRICT, fd, 0)
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5)
    sys.exit("막히지 않음: 시험을 중단합니다")
except PermissionError:
    print("외부 TCP 접속이 막힌 것을 확인함", flush=True)
os.execvp(sys.argv[1], sys.argv[1:])
