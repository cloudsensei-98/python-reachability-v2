from django.http import JsonResponse

from app.accounts import find_by_username, find_by_email
from app.documents import version_path


def lookup_username(request):
    username = request.GET.get("username", "")
    return JsonResponse({"ids": find_by_username(username)})


def lookup_email(request):
    email = request.GET.get("email", "")
    return JsonResponse({"ids": find_by_email(email)})


def document_version(request):
    doc_ver_id = request.GET.get("id", "")
    file_name = request.GET.get("file", "orig.pdf")
    return JsonResponse({"path": version_path(doc_ver_id, file_name)})
