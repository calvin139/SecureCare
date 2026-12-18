from fastapi import Request


DEMO_ACCOUNTS = {
    "patient1": ("patient", "Patient", "Alice Tan"),
    "patient2": ("patient", "Patient", "Bob Lim"),
    "doctor1": ("doctor", "Doctor", "Dr. Evelyn Wong"),
    "doctor2": ("doctor", "Doctor", "Dr. Marcus Chen · Appointment #3"),
    "nurse1": ("nurse", "Assigned nurse", "Nadia Lee · Appointment #3"),
    "nurse2": ("nurse", "Unassigned nurse", "Hannah Lim · Empty queue"),
    "admin": ("admin", "Administrator", "Security audit and account management"),
}


def local_demo_enabled(request: Request) -> bool:
    """Show and accept demo controls only on the local demo server."""
    return (
        getattr(request.app.state, "local_demo", False)
        and request.client is not None
        and request.client.host == "127.0.0.1"
        and request.url.hostname in {"127.0.0.1", "localhost"}
    )
