import socket
import threading
from nacl.public import PrivateKey, Box

# --- 설정 ---
HOST = "127.0.0.1"
PORT = 9999
MAX_MSG_LENGTH = 4096

# --- 서버 상태 ---
server_sk = PrivateKey.generate()
server_pk = server_sk.public_key
clients = {}  # {client_id: {"socket": socket, "box": Box}}
clients_lock = threading.Lock()

# --- 메시지 프로토콜 ---
def send_message(sock, box, msg: bytes):
    """메시지를 암호화하고 길이와 함께 전송"""
    if len(msg) > MAX_MSG_LENGTH:
        raise ValueError("Message is too long")
    encrypted_msg = box.encrypt(msg)
    sock.sendall(len(encrypted_msg).to_bytes(4, 'big') + encrypted_msg)

def receive_message(sock, box):
    """길이를 먼저 받아 메시지를 수신하고 복호화"""
    try:
        msg_len_bytes = sock.recv(4)
        if not msg_len_bytes:
            return None
        msg_len = int.from_bytes(msg_len_bytes, 'big')

        if msg_len > MAX_MSG_LENGTH * 2: # 암호화로 길이가 늘어나는 것을 감안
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

# --- 메시지 라우팅 ---
def broadcast(message: str, origin_client_id: str):
    """모든 클라이언트에게 메시지 전송"""
    with clients_lock:
        for client_id, client_info in clients.items():
            try:
                full_message = f"[{origin_client_id}]->[all]: {message}"
                send_message(client_info["socket"], client_info["box"], full_message.encode())
            except Exception as e:
                print(f"[오류] {client_id}에게 브로드캐스트 실패: {e}")

def unicast(message: str, recipient_id: str, origin_client_id: str):
    """특정 클라이언트에게 메시지 전송"""
    with clients_lock:
        if recipient_id in clients:
            try:
                client_info = clients[recipient_id]
                full_message = f"[{origin_client_id}]->[{recipient_id}]: {message}"
                send_message(client_info["socket"], client_info["box"], full_message.encode())
                print(f"[유니캐스트] {origin_client_id} -> {recipient_id}")
            except Exception as e:
                print(f"[오류] {recipient_id}에게 유니캐스트 실패: {e}")
        else:
            # 메시지를 보낸 클라이언트에게 수신자가 없음을 알림
            origin_client_info = clients[origin_client_id]
            error_message = f"[시스템] '{recipient_id}' 클라이언트를 찾을 수 없습니다."
            send_message(origin_client_info["socket"], origin_client_info["box"], error_message.encode())


# --- 클라이언트 핸들러 ---
def handle_client(client_socket, addr):
    client_id = f"{addr[0]}:{addr[1]}"
    print(f"[연결] 새 클라이언트: {client_id}")

    try:
        # 키 교환
        client_socket.sendall(bytes(server_pk))
        client_pk_bytes = client_socket.recv(32)
        if not client_pk_bytes or len(client_pk_bytes) != 32:
            print(f"[오류] {client_id}: 공개키 수신 실패")
            return
        
        client_pk = Box.decode_pk(client_pk_bytes)
        box = Box(server_sk, client_pk)

        # 클라이언트 등록
        with clients_lock:
            clients[client_id] = {"socket": client_socket, "box": box}
        
        broadcast(f"새로운 클라이언트가 접속했습니다.", "서버")
        print(f"[서버] 현재 접속자 수: {len(clients)}")

        # 메시지 수신 및 처리 루프
        while True:
            message_bytes = receive_message(client_socket, box)
            if message_bytes is None:
                break
            
            message = message_bytes.decode()
            print(f"[수신] {client_id}: {message}")

            if message.lower() == "end":
                break

            # 메시지 형식 파싱: "target_id:message"
            if ":" in message:
                recipient_id, content = message.split(":", 1)
                content = content.strip()
                if recipient_id.lower() == "all":
                    broadcast(content, client_id)
                else:
                    unicast(content, recipient_id, client_id)
            else:
                # 형식이 맞지 않으면 브로드캐스트
                broadcast(message, client_id)

    except Exception as e:
        print(f"[오류] {client_id}: {e}")
    finally:
        # 클라이언트 연결 종료 및 정리
        with clients_lock:
            if client_id in clients:
                del clients[client_id]
        
        client_socket.close()
        broadcast(f"클라이언트가 떠났습니다.", "서버")
        print(f"[연결 종료] {client_id}")
        print(f"[서버] 현재 접속자 수: {len(clients)}")


# --- 메인 서버 루프 ---
def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[서버] 시작됨 (주소: {HOST}:{PORT})")

    while True:
        client_socket, addr = server.accept()
        thread = threading.Thread(target=handle_client, args=(client_socket, addr))
        thread.daemon = True
        thread.start()

if __name__ == "__main__":
    main()
