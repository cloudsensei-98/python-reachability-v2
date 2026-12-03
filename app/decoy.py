from app.shadow import filter_users_by_username, docver_path


def filter_users_by_email(email):
    return []


def run(username, email, doc_ver_id):
    a = filter_users_by_username(username)
    b = filter_users_by_email(email)
    c = docver_path(doc_ver_id, "orig.pdf")
    return a, b, c
