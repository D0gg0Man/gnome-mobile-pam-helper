/*
 * gnome-mobile-pam-helper -- minimal setuid PAM authentication helper.
 *
 * GNOME Shell's lock screen normally re-authenticates through GDM. On a
 * gdm-free FuriOS GNOME Mobile session there is no org.gnome.DisplayManager,
 * so the shell's ShellUserVerifier falls back to spawning this helper.
 *
 * Security model:
 *   - Authenticates ONLY the real (calling) uid -- the username argument, if
 *     any, is ignored. A caller can therefore only verify their own password,
 *     never probe another account.
 *   - The password is read from stdin (never argv, so it cannot leak via
 *     /proc/<pid>/cmdline or `ps`).
 *   - Installed setuid root so PAM can consult the shadow database, but it
 *     never runs anything as root on the caller's behalf.
 *
 * Exit status: 0 = authenticated, 1 = denied, 2 = internal error.
 */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
#include <unistd.h>

#define GM_PAM_SERVICE "gnome-mali"

static char g_password[512];

static int conv_fn(int num_msg, const struct pam_message **msg,
                   struct pam_response **resp, void *appdata)
{
    (void) appdata;
    if (num_msg <= 0)
        return PAM_CONV_ERR;
    struct pam_response *r = calloc((size_t) num_msg, sizeof(*r));
    if (!r)
        return PAM_BUF_ERR;
    for (int i = 0; i < num_msg; i++) {
        switch (msg[i]->msg_style) {
        case PAM_PROMPT_ECHO_OFF:
        case PAM_PROMPT_ECHO_ON:
            r[i].resp = strdup(g_password);
            break;
        default:
            r[i].resp = NULL;
            break;
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

int main(void)
{
    /* Read the password from stdin (strip a single trailing newline). */
    if (!fgets(g_password, sizeof g_password, stdin)) {
        memset(g_password, 0, sizeof g_password);
        return 2;
    }
    size_t len = strlen(g_password);
    if (len && g_password[len - 1] == '\n')
        g_password[len - 1] = '\0';

    /* Authenticate the real (calling) user only. */
    struct passwd *pw = getpwuid(getuid());
    if (!pw || !pw->pw_name) {
        memset(g_password, 0, sizeof g_password);
        return 2;
    }

    struct pam_conv conv = { conv_fn, NULL };
    pam_handle_t *pamh = NULL;
    int rc = pam_start(GM_PAM_SERVICE, pw->pw_name, &conv, &pamh);
    if (rc != PAM_SUCCESS) {
        memset(g_password, 0, sizeof g_password);
        return 2;
    }

    rc = pam_authenticate(pamh, 0);
    int authenticated = (rc == PAM_SUCCESS);
    if (authenticated) {
        int acct = pam_acct_mgmt(pamh, 0);
        authenticated = (acct == PAM_SUCCESS || acct == PAM_NEW_AUTHTOK_REQD);
    }

    pam_end(pamh, rc);
    memset(g_password, 0, sizeof g_password);
    return authenticated ? 0 : 1;
}
