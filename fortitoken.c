// SPDX-License-Identifier: GPL-2.0-or-later
/* Interactive, peer-only IKEv1 XAuth for two successive FortiToken requests. */
#include <sa/xauth/xauth_method.h>
#include <utils/process.h>
#include <errno.h>
#include <stdatomic.h>
#include <unistd.h>

typedef struct {
	xauth_method_t method;
	identification_t *user, *server; /* server is set only for :stored */
	enum { PASSWORD, TOKEN, DONE } stage;
} peer_t;

/* anti-overengineering: one system agent per daemon. Use session-specific agents for concurrency. */
static atomic_flag busy = ATOMIC_FLAG_INIT;

static bool ask(bool token, chunk_t *answer)
{
	char *args[] = {
		/* Also bound a helper that stalls outside its own prompt loop. */
		"/usr/bin/timeout", "--kill-after=2s", "35s",
		"/usr/bin/systemd-ask-password", "--no-tty", "--timeout=30", "-n",
		token ? "VPN: FortiToken (6 digits)" : "VPN: XAuth password", NULL,
	};
	int fd, status;
	process_t *child = process_start(args, NULL, NULL, &fd, NULL, TRUE);
	if (!child)
	{
		return FALSE;
	}

	size_t cap = answer->len, len = 0;
	ssize_t n = 0;
	while (len < cap)
	{
		n = read(fd, answer->ptr + len, cap - len);
		if (n < 0 && errno == EINTR)
		{
			continue;
		}
		if (n <= 0)
		{
			break;
		}
		len += n;
	}
	close(fd);
	if (!child->wait(child, &status) || status || n != 0 || !len ||
		memchr(answer->ptr, 0, len) || memchr(answer->ptr, '\n', len) ||
		memchr(answer->ptr, '\r', len))
	{
		return FALSE;
	}
	if (token)
	{
		if (len != 6)
		{
			return FALSE;
		}
		for (size_t i = 0; i < len; i++)
		{
			if (answer->ptr[i] < '0' || answer->ptr[i] > '9')
			{
				return FALSE;
			}
		}
	}
	answer->len = len;
	return TRUE;
}

/* A vendor token prompt can reuse the password field. Do not display
 * gateway strings or treat a password retry as a token challenge. */
static chunk_t trim_label(chunk_t label)
{
	while (label.len && memchr(": ", label.ptr[label.len - 1], 2))
	{
		label.len--;
	}
	return label;
}

static bool token_label(chunk_t label)
{
	static const char *const names[] = {
		"otp", "totp", "token", "token code", "fortitoken", "fortitoken code",
	};
	label = trim_label(label);
	for (size_t i = 0; i < countof(names); i++)
	{
		if (label.len == strlen(names[i]) &&
			!strncasecmp((char*)label.ptr, names[i], label.len))
		{
			return TRUE;
		}
	}
	return FALSE;
}

static configuration_attribute_type_t requested(cp_payload_t *in, bool token, int *type)
{
	configuration_attribute_t *attr;
	configuration_attribute_type_t field = 0;
	bool username = FALSE, labeled = FALSE;
	enumerator_t *it = in->create_attribute_enumerator(in);

	while (it->enumerate(it, &attr))
	{
		switch (attr->get_type(attr))
		{
			case XAUTH_TYPE:
				if (*type != -1 || attr->get_chunk(attr).len != 2 ||
					attr->payload_interface.get_length(&attr->payload_interface) != 4)
				{
					goto invalid;
				}
				*type = attr->get_value(attr);
				/* 0 = generic, 1 = RADIUS-CHAP, 2 = OTP. */
				if (*type != 0 && !(token && *type == 2))
				{
					goto invalid;
				}
				break;
			case XAUTH_MESSAGE:
				labeled |= token_label(attr->get_chunk(attr));
				break;
			case XAUTH_USER_NAME:
				if (token || username)
				{
					goto invalid;
				}
				username = TRUE;
				break;
			case XAUTH_PASSCODE:
				if (!token)
				{
					goto invalid;
				}
				/* fall through */
			case XAUTH_USER_PASSWORD:
				if (field)
				{
					goto invalid;
				}
				field = attr->get_type(attr);
				chunk_t label = trim_label(attr->get_chunk(attr));
				if (!token && label.len &&
					(label.len != 8 || strncasecmp((char*)label.ptr, "password", 8)))
				{
					goto invalid;
				}
				labeled |= token_label(label);
				break;
			default:
				goto invalid;
		}
	}
	it->destroy(it);
	if (token)
	{
		return labeled || *type == 2 || field == XAUTH_PASSCODE ? field : 0;
	}
	return username && !labeled ? field : 0;

invalid:
	it->destroy(it);
	return 0;
}

static status_t initiate(xauth_method_t *method, cp_payload_t **out)
{
	return FAILED;
}

static status_t respond(xauth_method_t *method, cp_payload_t *in, cp_payload_t **out)
{
	peer_t *peer = (peer_t*)method;
	bool token = peer->stage == TOKEN;
	uint8_t buf[1025];
	chunk_t answer = chunk_from_thing(buf);
	shared_key_t *password = NULL;
	configuration_attribute_type_t field;
	cp_payload_t *reply;
	int type = -1;

	*out = NULL;
	if (peer->stage == DONE)
	{
		return FAILED;
	}
	peer->stage = DONE;
	if (in->get_type(in) != CFG_REQUEST || !(field = requested(in, token, &type)))
	{
		DBG1(DBG_IKE, "unsupported FortiToken XAuth request");
		return FAILED;
	}
	if (!token && peer->server)
	{
		/* Match xauth-generic's peer and server lookup. */
		password = lib->credmgr->get_shared(lib->credmgr, SHARED_EAP,
											 peer->user, peer->server);
		if (!password)
		{
			DBG1(DBG_IKE, "no stored XAuth password found");
			return FAILED;
		}
		answer = password->get_key(password);
		if (!answer.len || answer.len >= sizeof(buf))
		{
			password->destroy(password);
			DBG1(DBG_IKE, "invalid stored XAuth password length");
			return FAILED;
		}
	}
	else if (!ask(token, &answer))
	{
		memwipe(buf, sizeof(buf));
		DBG1(DBG_IKE, "FortiToken prompt failed or input was invalid");
		return FAILED;
	}

	reply = cp_payload_create_type(PLV1_CONFIGURATION, CFG_REPLY);
	reply->set_identifier(reply, in->get_identifier(in));
	if (type >= 0)
	{
		reply->add_attribute(reply, configuration_attribute_create_value(XAUTH_TYPE, type));
	}
	if (!token)
	{
		reply->add_attribute(reply, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_USER_NAME,
			peer->user->get_encoding(peer->user)));
		peer->stage = TOKEN;
	}
	reply->add_attribute(reply, configuration_attribute_create_chunk(
		PLV1_CONFIGURATION_ATTRIBUTE, field, answer));
	DESTROY_IF(password);
	memwipe(buf, sizeof(buf));
	*out = reply;
	return NEED_MORE;
}

static identification_t *identity(xauth_method_t *method)
{
	return ((peer_t*)method)->user;
}

static void destroy_peer(xauth_method_t *method)
{
	peer_t *peer = (peer_t*)method;
	peer->user->destroy(peer->user);
	DESTROY_IF(peer->server);
	free(peer);
	atomic_flag_clear(&busy);
}

static xauth_method_t *create_peer(identification_t *server,
								   identification_t *user, char *profile)
{
	peer_t *peer;
	bool stored = profile && streq(profile, "stored");

	/* Without an explicit backend charon may try every registered method. */
	if (!profile || (!stored && !streq(profile, "interactive")) ||
		!user || (stored && !server) ||
		atomic_flag_test_and_set(&busy))
	{
		return NULL;
	}
	INIT(peer,
		.method = {
			.initiate = initiate,
			.process = respond,
			.get_identity = identity,
			.destroy = destroy_peer,
		},
		.user = user->clone(user),
		.server = stored ? server->clone(server) : NULL,
		.stage = PASSWORD,
	);
	return &peer->method;
}

static char *name(plugin_t *plugin)
{
	return "xauth-fortitoken";
}

static int features(plugin_t *plugin, plugin_feature_t **out)
{
	static plugin_feature_t list[] = {
		PLUGIN_CALLBACK(xauth_method_register, create_peer),
			PLUGIN_PROVIDE(XAUTH_PEER, "fortitoken"),
	};
	*out = list;
	return countof(list);
}

static void destroy_plugin(plugin_t *plugin)
{
	free(plugin);
}

PLUGIN_DEFINE(xauth_fortitoken)
{
	plugin_t *plugin;
	INIT(plugin,
		.get_name = name,
		.get_features = features,
		.destroy = destroy_plugin,
	);
	return plugin;
}
