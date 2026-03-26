"""
SAML Hello World - A minimal FastAPI app demonstrating SAML 2.0 authentication.

SAML Flow:
  1. User visits /login
  2. App builds an AuthnRequest and redirects the browser to the IdP's SSO URL
  3. IdP authenticates the user and POSTs a SAMLResponse to /acs
  4. App validates the SAMLResponse, extracts user identity and attributes
  5. User is shown their authenticated identity at /

Test IdP: mocksaml.com (https://mocksaml.com)
  - No registration needed, works out of the box
  - Pre-configured test users available at https://mocksaml.com

Setup:
  1. pip install -r requirements.txt
  2. uvicorn app:app --reload
  3. Visit http://localhost:8000 and click Login
"""

import os

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI(title="SAML Hello World")
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

# SessionMiddleware stores session data in a signed cookie
app.add_middleware(SessionMiddleware, secret_key=os.urandom(24))

SAML_PATH = os.path.join(os.path.dirname(__file__), "saml")


async def build_saml_request(request: Request) -> dict:
    """
    Translate a FastAPI Request into the dict format expected by python3-saml.

    The python3-saml library is framework-agnostic and requires a plain dict
    describing the current HTTP request rather than a framework-specific object.

    Args:
        request: The incoming FastAPI/Starlette Request object.

    Returns:
        dict: Normalized request data with keys: https, http_host,
              server_port, script_name, get_data, post_data, query_string.
    """
    form_data = {}
    if request.method == "POST":
        form_data = dict(await request.form())

    return {
        "https": "on" if request.url.scheme == "https" else "off",
        "http_host": request.url.hostname,
        "server_port": request.url.port or (443 if request.url.scheme == "https" else 8000),
        "script_name": request.url.path,
        "get_data": dict(request.query_params),
        "post_data": form_data,
        "query_string": request.url.query,
    }


def get_saml_auth(saml_request: dict) -> OneLogin_Saml2_Auth:
    """
    Instantiate a OneLogin_Saml2_Auth object from a normalized request dict.

    Reads SP and IdP configuration from saml/settings.json. The auth object
    is the main entry point for all SAML operations: building AuthnRequests,
    processing SAMLResponses, and handling logout.

    Args:
        saml_request: Normalized request dict produced by build_saml_request().

    Returns:
        OneLogin_Saml2_Auth: Configured SAML auth instance.
    """
    return OneLogin_Saml2_Auth(saml_request, custom_base_path=SAML_PATH)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """
    Home page. Renders the authenticated user's identity and IdP attributes,
    or a login prompt if no session exists.

    Args:
        request: The incoming request (used to read the session).

    Returns:
        TemplateResponse: index.html with user data, or login.html.
    """
    user = request.session.get("saml_user")
    if user:
        attrs = request.session.get("saml_attributes", {})
        return templates.TemplateResponse("index.html", {
            "request": request,
            "user": user,
            "attrs": attrs,
        })
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/login")
async def login(request: Request):
    """
    Initiate SP-initiated SAML SSO.

    Builds a SAML AuthnRequest, base64-encodes and deflates it, then
    redirects the user's browser to the IdP's SSO URL with the request
    embedded as a query parameter. The IdP will authenticate the user
    and POST a SAMLResponse back to /acs.

    Args:
        request: The incoming request.

    Returns:
        RedirectResponse: 302 redirect to the IdP SSO endpoint.
    """
    saml_req = await build_saml_request(request)
    auth = get_saml_auth(saml_req)
    try:
        sso_url = auth.login()
        return RedirectResponse(sso_url, status_code=302)
    except Exception as e:
        return templates.TemplateResponse("error.html", {
            "request": request,
            "errors": str(e),
            "reason": None,
        }, status_code=500)


@app.post("/acs")
async def acs(request: Request):
    """
    Assertion Consumer Service (ACS) — receives and validates the SAMLResponse.

    After the IdP authenticates the user it POSTs a base64-encoded, signed
    XML SAMLResponse to this endpoint. This function:
      1. Decodes and parses the XML
      2. Validates the IdP's XML signature against the certificate in settings.json
      3. Checks timestamps (NotBefore / NotOnOrAfter) to prevent replay attacks
      4. Extracts the NameID (primary user identifier) and attribute statements
      5. Persists them in the session for subsequent requests

    Args:
        request: The incoming POST request containing the SAMLResponse form field.

    Returns:
        RedirectResponse: Redirect to home on success.
        HTMLResponse: 400/401 error page on validation failure.
    """
    saml_req = await build_saml_request(request)
    auth = get_saml_auth(saml_req)
    try:
        auth.process_response()

        errors = auth.get_errors()
        if errors:
            reason = auth.get_last_error_reason()
            return templates.TemplateResponse("error.html", {
                "request": request,
                "errors": errors,
                "reason": reason,
            }, status_code=400)

        if not auth.is_authenticated():
            return templates.TemplateResponse("error.html", {
                "request": request,
                "errors": "Authentication failed",
                "reason": "The IdP did not confirm your identity.",
            }, status_code=401)

        # NameID is the canonical user identifier the IdP asserts (e.g. email)
        request.session["saml_user"] = auth.get_nameid()
        # Attributes are additional claims: first name, roles, department, etc.
        request.session["saml_attributes"] = auth.get_attributes()

        return RedirectResponse("/", status_code=302)
    except Exception as e:
        return templates.TemplateResponse("error.html", {
            "request": request,
            "errors": str(e),
            "reason": None,
        }, status_code=500)


@app.get("/logout")
async def logout(request: Request):
    """
    Initiate SAML Single Logout (SLO).

    Builds a LogoutRequest signed with the SP's private key and redirects
    the user to the IdP's SLO endpoint. The IdP invalidates its own session
    and redirects back to /sls to complete the flow.

    Args:
        request: The incoming request (reads NameID from session).

    Returns:
        RedirectResponse: 302 redirect to the IdP SLO endpoint.
    """
    saml_req = await build_saml_request(request)
    auth = get_saml_auth(saml_req)
    name_id = request.session.get("saml_user")
    try:
        slo_url = auth.logout(name_id=name_id)
        return RedirectResponse(slo_url, status_code=302)
    except Exception as e:
        return templates.TemplateResponse("error.html", {
            "request": request,
            "errors": str(e),
            "reason": None,
        }, status_code=500)


@app.get("/sls")
async def sls(request: Request):
    """
    Single Logout Service (SLS) — completes the logout flow.

    The IdP redirects here after processing the LogoutRequest. This function
    validates the LogoutResponse signature, clears the local session, and
    sends the user back to the home page.

    Args:
        request: The incoming request containing the SAMLResponse query param.

    Returns:
        RedirectResponse: Redirect to home after session is cleared.
        HTMLResponse: 400 error page if the LogoutResponse is invalid.
    """
    saml_req = await build_saml_request(request)
    auth = get_saml_auth(saml_req)

    try:
        redirect_url = auth.process_slo(delete_session_cb=lambda: request.session.clear())

        errors = auth.get_errors()
        if errors:
            return templates.TemplateResponse("error.html", {
                "request": request,
                "errors": errors,
                "reason": None,
            }, status_code=400)

        return RedirectResponse(redirect_url or "/", status_code=302)
    except Exception as e:
        return templates.TemplateResponse("error.html", {
            "request": request,
            "errors": str(e),
            "reason": None,
        }, status_code=500)


@app.get("/metadata")
async def metadata(request: Request):
    """
    Expose this SP's SAML metadata as XML.

    IdPs need this document to establish trust with the SP. It contains:
      - entityID: unique identifier for this SP
      - ACS URL: where the IdP should POST the SAMLResponse
      - SLO URL: where the IdP should redirect for logout
      - SP public certificate: used by the IdP to encrypt assertions

    For mocksaml.com no registration is needed — it accepts any SP out of the box.

    Args:
        request: The incoming request.

    Returns:
        Response: XML metadata document with Content-Type application/xml.
    """
    saml_req = await build_saml_request(request)
    auth = get_saml_auth(saml_req)
    settings = auth.get_settings()
    metadata_xml = settings.get_sp_metadata()

    try:
        errors = settings.validate_metadata(metadata_xml)
        if errors:
            return HTMLResponse(f"<h1>Metadata Error</h1><p>{errors}</p>", status_code=500)

        return Response(content=metadata_xml, media_type="application/xml")
    except Exception as e:
        return HTMLResponse(f"<h1>Metadata Error</h1><p>{str(e)}</p>", status_code=500)
