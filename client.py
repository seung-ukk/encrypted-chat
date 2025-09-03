import socket
import threading
from nacl.public import PrivateKey, Box

# --- 설정 ---
HOST = "127.0.0.1"
PORT = 9999
MAX_MSG_LENGTH = 4096

# --- 메시지 프로토콜 (서버와 동일) ---
def send_message(sock, box, msg: bytes):
    if len(msg) > MAX_MSG_LENGTH:
        raise ValueError("Message is too long")
    encrypted_msg = box.encrypt(msg)
    sock.sendall(len(encrypted_msg).to_bytes(4, 'big') + encrypted_msg)

def receive_message(sock, box):
    try:
        msg_len_bytes = sock.recv(4)
        if not msg_len_bytes:
            return None
        msg_len = int.from_bytes(msg_len_bytes, 'big')

        if msg_len > MAX_MSG_LENGTH * 2:
            raise ValueError("Received message length is too long")

        encrypted_msg = b''
        while len(encrypted_msg) < msg_len:
            packet = sock.recv(msg_len - len(encrypted_msg))
            if not packet:
                return None
            encrypted_msg += packet
        
        return box.decrypt(encrypted_msg)
    except (ValueError, ConnectionResetError):
        return None

# --- 메시지 수신 루프 ---
def receive_loop(sock, box):
    while True:
        try:
            message_bytes = receive_message(sock, box)
            if message_bytes is None:
                print("\n[연결] 서버와의 연결이 끊어졌습니다.")
                break
            print(f"\r{message_bytes.decode()}\n입력: ", end="")
        except Exception as e:
            print(f"\n[오류] 메시지 수신 중 오류 발생: {e}")
            break
    sock.close()

# --- 메인 로직 ---
def main():
    # 키 생성
    client_sk = PrivateKey.generate()
    client_pk = client_sk.public_key

    # 서버 연결
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((HOST, PORT))
        print(f"[연결] 서버에 연결되었습니다. (주소: {HOST}:{PORT})")
    except ConnectionRefusedError:
        print("[오류] 서버에 연결할 수 없습니다. 서버가 실행 중인지 확인하세요.")
        return

    try:
        # 키 교환
        server_pk_bytes = sock.recv(32)
        if not server_pk_bytes or len(server_pk_bytes) != 32:
            print("[오류] 서버 공개키 수신 실패")
            return
        
        server_pk = Box.decode_pk(server_pk_bytes)
        sock.sendall(bytes(client_pk))
        box = Box(client_sk, server_pk)
        print("[성공] 암호화 채널이 생성되었습니다.")

        # 메시지 수신 스레드 시작
        receiver_thread = threading.Thread(target=receive_loop, args=(sock, box))
        receiver_thread.daemon = True
        receiver_thread.start()

        # 메시지 전송 루프 (메인 스레드)
        print("--- 메시지 보내기 ---")
        print("전체에게: all:내용 또는 그냥 내용")
        print("특정인에게: [IP:PORT]:내용")
        print("종료: end")
        
        while True:
            message = input("입력: ")
            if not sock._closed:
                send_message(sock, box, message.encode())
                if message.lower() == "end":
                    break
            else:
                break

    except Exception as e:
        print(f"[오류] 통신 중 오류 발생: {e}")
    finally:
        print("[종료] 클라이언트를 종료합니다.")
        sock.close()

if __name__ == "__main__":
    main()
