import email.policy

def eml_read(x):

    with open(x, "rb") as f:
        m = email.message_from_binary_file(f, policy=email.policy.default)
    return m