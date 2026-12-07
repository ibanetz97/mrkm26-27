# Лабораторна робота №3: Реалізація основних асиметричних криптосистем
# Для запуску в Google Colab за потреби виконайте: !pip install cryptography

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature


def demo_digital_signature():
    print("=== 2. Практичне дослідження цифрового підпису (Ed25519) ===")

    # 1. Генерація пари ключів (закритий та відкритий)
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    pub_hex = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    # 2. Тестове повідомлення
    message = b"Official document #301: Approve transfer of 1000 UAH"
    print(f"Початкове повідомлення: {message.decode()}")
    print(f"Відкритий ключ (hex):   {pub_hex}")

    # 3. Формування цифрового підпису закритим ключем
    signature = private_key.sign(message)
    print(f"Цифровий підпис (hex):  {signature.hex()[:64]}... (64 байти)")

    # 4. Перевірка підпису оригінальним відкритим ключем
    try:
        public_key.verify(signature, message)
        print("Перевірка 1 (оригінальне повідомлення, правильний ключ): УСПІШНО")
    except InvalidSignature:
        print("Перевірка 1: ПОМИЛКА")

    # 5. Зміна вихідного повідомлення та повторна перевірка
    modified_message = b"Official document #301: Approve transfer of 9999 UAH"
    print(f"Змінене повідомлення:   {modified_message.decode()}")
    try:
        public_key.verify(signature, modified_message)
        print("Перевірка 2 (змінене повідомлення): УСПІШНО")
    except InvalidSignature:
        print("Перевірка 2 (змінене повідомлення): InvalidSignature (ВІДХИЛЕНО)")

    # 6. Перевірка підпису іншим відкритим ключем
    other_private_key = ed25519.Ed25519PrivateKey.generate()
    other_public_key = other_private_key.public_key()
    try:
        other_public_key.verify(signature, message)
        print("Перевірка 3 (інший відкритий ключ): УСПІШНО")
    except InvalidSignature:
        print("Перевірка 3 (інший відкритий ключ): InvalidSignature (ВІДХИЛЕНО)")
    print()


def demo_key_agreement():
    print("=== 3. Практичне дослідження узгодження спільного секрету (X25519) ===")

    # 1. Alice генерує власну пару ключів
    alice_private = x25519.X25519PrivateKey.generate()
    alice_public = alice_private.public_key()

    # 2. Bob генерує власну пару ключів
    bob_private = x25519.X25519PrivateKey.generate()
    bob_public = bob_private.public_key()

    # 3. Обмін відкритими ключами (передаються відкритим каналом)
    alice_pub_bytes = alice_public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    bob_pub_bytes = bob_public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    print(f"Відкритий ключ Alice (hex): {alice_pub_bytes.hex()}")
    print(f"Відкритий ключ Bob (hex):   {bob_pub_bytes.hex()}")

    # 4. Alice формує спільний секрет (свій закритий + відкритий Bob)
    alice_shared_secret = alice_private.exchange(bob_public)

    # 5. Bob формує спільний секрет (свій закритий + відкритий Alice)
    bob_shared_secret = bob_private.exchange(alice_public)

    # 6. Порівняння отриманих секретів
    print(f"Спільний секрет Alice:      {alice_shared_secret.hex()}")
    print(f"Спільний секрет Bob:        {bob_shared_secret.hex()}")
    print(f"Секрети ідентичні:          {alice_shared_secret == bob_shared_secret}")


if __name__ == "__main__":
    demo_digital_signature()
    demo_key_agreement()
