import json
import pickle
import socket


class Connection:
    def __init__(self, sock):
        self.sock = sock

    def receive(self):
        size = int.from_bytes(self.sock.recv(4), "big")
        return self.sock.recv(size)


def decode_message(data):
    return pickle.loads(data)


def decode_safe(data):
    return json.loads(data)


def calculate(expression):
    return eval(expression)


def constant(name):
    return eval("CONSTANTS[" + repr(name) + "]")


CONSTANTS = {"pi": 3.14}


def console():
    while True:
        line = input("> ")
        if line == "quit":
            break
        print(calculate(line))


def serve():
    server = socket.create_server(("127.0.0.1", 9000))
    client, _ = server.accept()
    message = decode_message(Connection(client).receive())
    print(message)
