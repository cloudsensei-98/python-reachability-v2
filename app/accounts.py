from allauth.account.utils import filter_users_by_username, filter_users_by_email


def find_by_username(username):
    matches = filter_users_by_username(username)
    return [user.pk for user in matches]


def find_by_email(email):
    matches = filter_users_by_email(email)
    return [user.pk for user in matches]
