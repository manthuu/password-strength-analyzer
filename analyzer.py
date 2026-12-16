print("Password Strength Analyzer")
Password = input("Password:")
Length = len(Password)
print("Length:",Length)
has_upper = any(char.isupper() for char in Password)

if has_upper:
    print("Has an uppercase letter")
else:
    print("Add an uppercase letter")
