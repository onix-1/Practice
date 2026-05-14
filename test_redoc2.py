from redoc2_gui import REDOCII

key = b"0123456789ABCDEF"
cipher = REDOCII(key)

test_text = "REDOC-II шифрование: Конфиденциальные данные сотрудника Иванова А.А. - зарплата 75000 рублей, паспорт 4512 345678, дата рождения 15.03.1985"

print("Исходный текст:", test_text)

encrypted = cipher.encrypt(test_text)
print("\nЗашифровано (hex):", encrypted.hex())

decrypted = cipher.decrypt(encrypted).decode('utf-8')
print("\nРасшифровано:", decrypted)

if test_text == decrypted:
    print("\n✓ ТЕСТ ПРОЙДЕН: шифрование и дешифрование работают корректно")
else:
    print("\n✗ ОШИБКА: текст не совпадает")