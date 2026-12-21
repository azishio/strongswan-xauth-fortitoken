// SPDX-License-Identifier: GPL-2.0-or-later
/* Load the real plugin into an isolated libcharon, replacing only the agent. */
#include <daemon.h>
#include <credentials/sets/mem_cred.h>
#include <utils/process.h>
#undef NDEBUG
#include <assert.h>
#include <unistd.h>

static char *input;
static int exit_code;
static int request_type = -1;
static char *label;
static bool expect_token;
static identification_t *user, *server;

static bool waited(process_t *child, int *code)
{
	*code = exit_code;
	return TRUE;
}

process_t *process_start(char *const argv[], char *const envp[],
						 int *in, int *out, int *err, bool close_all)
{
	static process_t child = { .wait = waited };
	int fds[2];

	assert(input && !envp && !in && out && !err && close_all);
	assert(streq(argv[0], "/usr/bin/timeout"));
	assert(streq(argv[1], "--kill-after=2s") && streq(argv[2], "35s"));
	argv += 3;
	assert(streq(argv[0], "/usr/bin/systemd-ask-password"));
	assert(streq(argv[1], "--no-tty") && streq(argv[2], "--timeout=30"));
	assert(streq(argv[3], "-n") && !argv[5]);
	assert(streq(argv[4], expect_token ? "VPN: FortiToken (6 digits)" :
										 "VPN: XAuth password"));
	assert(pipe(fds) == 0);
	assert(write(fds[1], input, strlen(input)) == (ssize_t)strlen(input));
	close(fds[1]);
	*out = fds[0];
	input = NULL;
	return &child;
}

static xauth_method_t *create(char *name)
{
	return charon->xauth->create_instance(charon->xauth, name, XAUTH_PEER,
										 server, user);
}

static void check_exchange(xauth_method_t *method, bool first,
						   configuration_attribute_type_t field,
						   char *value, bool ok, bool stored)
{
	cp_payload_t *req = cp_payload_create_type(PLV1_CONFIGURATION, CFG_REQUEST);
	cp_payload_t *reply = NULL;
	configuration_attribute_t *attr;
	enumerator_t *it;

	req->set_identifier(req, 42);
	if (request_type >= 0)
	{
		req->add_attribute(req, configuration_attribute_create_value(
			XAUTH_TYPE, request_type));
	}
	if (first)
	{
		req->add_attribute(req, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_USER_NAME, chunk_empty));
	}
	req->add_attribute(req, configuration_attribute_create_chunk(
		PLV1_CONFIGURATION_ATTRIBUTE, field,
		chunk_from_str(label ?: (first ? "Password:" : "TOTP:"))));
	input = stored ? NULL : value;
	expect_token = !first;
	assert(method->process(method, req, &reply) == (ok ? NEED_MORE : FAILED));
	req->destroy(req);
	assert(!input);
	if (!ok)
	{
		assert(!reply);
		return;
	}
	assert(reply && reply->get_type(reply) == CFG_REPLY);
	assert(reply->get_identifier(reply) == 42);
	it = reply->create_attribute_enumerator(reply);
	if (request_type >= 0)
	{
		assert(it->enumerate(it, &attr) && attr->get_type(attr) == XAUTH_TYPE);
		assert(attr->get_value(attr) == request_type);
	}
	if (first)
	{
		assert(it->enumerate(it, &attr) && attr->get_type(attr) == XAUTH_USER_NAME);
		assert(chunk_equals(attr->get_chunk(attr), user->get_encoding(user)));
	}
	assert(it->enumerate(it, &attr) && attr->get_type(attr) == field);
	assert(chunk_equals(attr->get_chunk(attr), chunk_from_str(value)));
	assert(!it->enumerate(it, &attr));
	it->destroy(it);
	reply->destroy(reply);
}

static void exchange(xauth_method_t *method, bool first,
					 configuration_attribute_type_t field, char *value, bool ok)
{
	check_exchange(method, first, field, value, ok, FALSE);
}

static void stored_password(char *expected)
{
	xauth_method_t *method = create("fortitoken:stored");
	assert(method);
	check_exchange(method, TRUE, XAUTH_USER_PASSWORD, expected, expected != NULL, TRUE);
	exchange(method, FALSE, XAUTH_USER_PASSWORD, expected ? "012345" : NULL,
			 expected != NULL);
	method->destroy(method);
}

static void check_credentials(void)
{
	mem_cred_t *creds = mem_cred_create();
	identification_t *other = identification_create_from_string("@two.example.org");

	lib->credmgr->add_set(lib->credmgr, &creds->set);
	creds->add_shared(creds, shared_key_create(SHARED_IKE,
		chunk_clone(chunk_from_str("wrong type"))), user->clone(user), NULL);
	stored_password(NULL);

	creds->add_shared(creds, shared_key_create(SHARED_EAP,
		chunk_clone(chunk_from_str("user only"))), user->clone(user), NULL);
	stored_password("user only");
	creds->add_shared(creds, shared_key_create(SHARED_EAP,
		chunk_clone(chunk_from_str("first gateway"))),
		user->clone(user), server->clone(server), NULL);
	creds->add_shared(creds, shared_key_create(SHARED_EAP,
		chunk_clone(chunk_from_str("second gateway"))),
		user->clone(user), other->clone(other), NULL);
	stored_password("first gateway");
	server->destroy(server);
	server = other;
	stored_password("second gateway");

	xauth_method_t *method = create("fortitoken:stored");
	assert(method);
	check_exchange(method, TRUE, XAUTH_USER_PASSWORD, "second gateway", TRUE, TRUE);
	exchange(method, FALSE, XAUTH_USER_PASSWORD, "invalid", FALSE);
	method->destroy(method);

	method = create("fortitoken:interactive");
	assert(method);
	exchange(method, TRUE, XAUTH_USER_PASSWORD, "typed", TRUE);
	method->destroy(method);

	creds->clear(creds);
	creds->add_shared(creds, shared_key_create(SHARED_EAP, chunk_alloc(1025)),
					  user->clone(user), NULL);
	stored_password(NULL);
	lib->credmgr->remove_set(lib->credmgr, &creds->set);
	creds->destroy(creds);
}

static void reject_type(bool duplicate)
{
	xauth_method_t *method = create("fortitoken:interactive");
	cp_payload_t *req = cp_payload_create_type(PLV1_CONFIGURATION, CFG_REQUEST);
	cp_payload_t *reply = NULL;

	if (duplicate)
	{
		req->add_attribute(req, configuration_attribute_create_value(XAUTH_TYPE, 0));
		req->add_attribute(req, configuration_attribute_create_value(XAUTH_TYPE, 0));
	}
	else
	{
		req->add_attribute(req, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_TYPE, chunk_from_chars(0, 0)));
	}
	req->add_attribute(req, configuration_attribute_create_chunk(
		PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_USER_NAME, chunk_empty));
	req->add_attribute(req, configuration_attribute_create_chunk(
		PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_USER_PASSWORD, chunk_empty));
	assert(method && method->process(method, req, &reply) == FAILED && !reply);
	req->destroy(req);
	method->destroy(method);
}

int main(void)
{
	char *backend = "fortitoken:interactive";
	xauth_method_t *method;

	assert(library_init("", "fortitoken-test"));
	assert(libcharon_init());
	lib->plugins->add_path(lib->plugins, ".");
	lib->settings->set_bool(lib->settings, "%s.load_modular", TRUE, lib->ns);
	assert(lib->settings->load_files_section(lib->settings,
		"xauth-fortitoken.conf", TRUE, "%s.plugins", lib->ns));
	assert(lib->plugins->load(lib->plugins, ""));
	user = identification_create_from_string("alice");
	server = identification_create_from_string("@one.example.org");
	assert(!create(NULL) && !create("fortitoken") && !create("fortitoken:other"));

	check_credentials();
	reject_type(FALSE);
	reject_type(TRUE);

	char *tokens[] = {"012345", "678901", "", "12345", "1234567", "12a456", "123456\n"};
	for (size_t i = 0; i < countof(tokens); i++)
	{
		method = create(backend);
		assert(method && !create(backend));
		exchange(method, TRUE, XAUTH_USER_PASSWORD, "fake password", TRUE);
		exchange(method, FALSE, i == 1 ? XAUTH_PASSCODE : XAUTH_USER_PASSWORD,
				 tokens[i], i < 2);
		exchange(method, FALSE, XAUTH_USER_PASSWORD, NULL, FALSE);
		method->destroy(method);
	}

	method = create(backend);
	exchange(method, FALSE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);
	method = create(backend);
	exchange(method, TRUE, XAUTH_USER_PASSWORD, "fake", TRUE);
	exchange(method, TRUE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);
	method = create(backend);
	request_type = 1;
	exchange(method, TRUE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);

	method = create(backend);
	request_type = 0;
	exchange(method, TRUE, XAUTH_USER_PASSWORD, "dummy", TRUE);
	request_type = 2;
	label = "";
	exchange(method, FALSE, XAUTH_USER_PASSWORD, "123456", TRUE);
	method->destroy(method);

	method = create(backend);
	request_type = -1;
	label = "Password:";
	exchange(method, TRUE, XAUTH_USER_PASSWORD, "dummy", TRUE);
	exchange(method, FALSE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);

	method = create(backend);
	label = "FortiToken Code: ";
	exchange(method, TRUE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);

	method = create(backend);
	label = NULL;
	exit_code = 1;
	exchange(method, TRUE, XAUTH_USER_PASSWORD, "cancelled", FALSE);
	exchange(method, FALSE, XAUTH_USER_PASSWORD, NULL, FALSE);
	method->destroy(method);

	server->destroy(server);
	user->destroy(user);
	libcharon_deinit();
	library_deinit();
	puts("XAuth plugin checks passed");
}
