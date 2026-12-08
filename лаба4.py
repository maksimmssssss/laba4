from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def aes_ecb_encrypt(text, key):
    if len(key) != 16:
        raise ValueError('Ключ повинен містити 16 байтів.')
    if not text or len(text) % 16 != 0:
        raise ValueError('Довжина тексту повинна бути кратною 16 байтам.')

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(text) + encryptor.finalize()


def aes_cbc_encrypt(text, key, iv):
    if len(key) != 16 or len(iv) != 16:
        raise ValueError('Ключ та IV повинні містити по 16 байтів.')

    padder = padding.PKCS7(128).padder()
    padded = padder.update(text) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(ciphertext, key, iv):
    if len(key) != 16 or len(iv) != 16:
        raise ValueError('Ключ та IV повинні містити по 16 байтів.')
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError('Довжина шифротексту повинна бути кратною 16 байтам.')

    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    text = unpadder.update(padded) + unpadder.finalize()
    return text, len(padded) - len(text)


def check_examples():
    key = b'AURUM_KEY_2026!!'
    iv = b'INIT_VECTOR_0001'

    result1 = aes_ecb_encrypt(b'SECURE_BLOCK_128', key)
    print('1. AES-128-ECB:', result1.hex().upper())

    result2 = aes_cbc_encrypt(b'HELLO_AES!!', key, iv)
    print('2. AES-128-CBC:', result2.hex().upper())

    ciphertext = bytes.fromhex('866DE281095ADE9E4719A1703F630E64')
    text, count = aes_cbc_decrypt(ciphertext, b'1234567890ABCDEF', b'FEDCBA0987654321')
    print('3а. Відкритий текст:', text.decode('ascii'))
    print('3б. Кількість байтів padding:', count)


def main():
    while True:
        print('\n1 - Шифрування даних AES-128 у режимі ECB')
        print('2 - Шифрування даних AES-128 у режимі CBC з IV та PKCS#7')
        print('3 - Розшифрування даних AES-128-CBC та визначення кількості байтів доповнення (padding)')
        print('4 - Перевірити контрольні приклади')
        print('0 - Вихід')
        choice = input('Оберіть пункт: ')

        try:
            if choice == '1':
                text = input('Введіть текст: ').encode('utf-8')
                key = input('Введіть ключ (16 байтів): ').encode('utf-8')
                result = aes_ecb_encrypt(text, key)
                print('Шифротекст HEX:', result.hex().upper())
            elif choice == '2':
                text = input('Введіть текст: ').encode('utf-8')
                key = input('Введіть ключ (16 байтів): ').encode('utf-8')
                iv = input('Введіть IV (16 байтів): ').encode('utf-8')
                result = aes_cbc_encrypt(text, key, iv)
                print('Шифротекст HEX:', result.hex().upper())
            elif choice == '3':
                ciphertext = bytes.fromhex(input('Введіть шифротекст HEX: '))
                key = input('Введіть ключ (16 байтів): ').encode('utf-8')
                iv = input('Введіть IV (16 байтів): ').encode('utf-8')
                text, count = aes_cbc_decrypt(ciphertext, key, iv)
                print('Відкритий текст:', text.decode('utf-8'))
                print('Кількість байтів padding:', count)
            elif choice == '4':
                check_examples()
            elif choice == '0':
                break
            else:
                print('Невірний пункт меню.')
        except ValueError as error:
            print('Помилка:', error)


if __name__ == '__main__':
    main()
