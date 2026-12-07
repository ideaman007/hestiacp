<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
$TAB = "USER";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Prevent other users with admin privileges from managing SSH keys of the ROOT_USER account.
// An SSH key for ROOT_USER is equivalent to taking over the account.
$target_user = $user_plain;
if ($_SESSION["userContext"] === "admin" && !empty($_GET["user"])) {
	$target_user = htmlentities($_GET["user"]);
}
if (is_protected_root_target($target_user)) {
	header("Location: /list/user/");
	exit();
}

// Check POST request
if (!empty($_POST["ok"]) && $read_only !== true) {
	// Check token
	verify_csrf($_POST);

	// Check empty fields
	if (empty($_POST["v_key"])) {
		$errors[] = _("SSH Key");
	}
	if (!empty($errors[0])) {
		foreach ($errors as $i => $error) {
			if ($i == 0) {
				$error_msg = $error;
			} else {
				$error_msg = $error_msg . ", " . $error;
			}
		}
		$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), $error_msg);
	}

	if ($_SESSION["userContext"] === "admin" && !empty($_GET["user"])) {
		$user = quoteshellarg($_GET["user"]);
	}

	if (empty($_SESSION["error_msg"])) {
		if ($_POST) {
			//key if key already exists
			exec(HESTIA_CMD . "v-list-user-ssh-key " . $user . " json", $output, $return_var);
			$raw = trim(implode("", $output));
			unset($output);
			// No output means no authorized_keys file yet
			$data = $raw === "" ? [] : json_decode($raw, true);
			if ($return_var !== 0 || !is_array($data)) {
				// Without the current list the duplicate checks below can't work
				$_SESSION["error_msg"] = _("Unable to read the existing SSH keys.");
				$data = [];
			}
			$keylist = [];
			$idlist = [];
			foreach ($data as $key => $value) {
				$idlist[] = trim($value["ID"]);
				$keylist[] = trim($value["KEY"]);
			}

			// Browsers send textarea line breaks as CRLF; a pasted key must be
			// exactly one line, anything after it would be written to the file too
			$v_key_input = trim($_POST["v_key"]);
			// Keep an earlier error (list not readable), it points to a server problem
			if (empty($_SESSION["error_msg"]) && preg_match("/[\r\n]/", $v_key_input)) {
				$_SESSION["error_msg"] = _("Please paste a single SSH public key on one line.");
			}

			// Find the key type and the base64 key wherever they are, so keys with
			// options in front (from="...",restrict ssh-ed25519 ...) work too.
			// Everything after the key is the comment, used as the key ID.
			$v_key_blob = "";
			$v_key_id = "";
			if (
				preg_match(
					'/(?:^|\s)(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+\/]+=*)(?:\s+(.*))?$/',
					$v_key_input,
					$v_key_match,
				)
			) {
				$v_key_blob = $v_key_match[1];
				// Same form as v-list-user-ssh-key shows: single spaces
				$v_key_id = trim(preg_replace("/\s+/", " ", $v_key_match[2] ?? ""));
			}
			if ($v_key_id === "") {
				$v_key_id = md5(time());
				$v_key_input .= " " . $v_key_id;
			}

			// v-list-user-ssh-key returns the SHA256 fingerprint as KEY and the
			// whole comment as ID, so compare like with like
			$v_key_decoded = $v_key_blob === "" ? false : base64_decode($v_key_blob, true);
			$v_key_fingerprint =
				$v_key_decoded === false
					? ""
					: "SHA256:" . rtrim(base64_encode(hash("sha256", $v_key_decoded, true)), "=");

			// Only when nothing failed above: an earlier error is the more useful one
			if (empty($_SESSION["error_msg"])) {
				//for deleting / revoking key the comment is used therefore needs to be unique
				if (in_array($v_key_id, $idlist, true)) {
					$_SESSION["error_msg"] = _("SSH Key already exists.");
				}
				if ($v_key_fingerprint !== "" && in_array($v_key_fingerprint, $keylist, true)) {
					$_SESSION["error_msg"] = _("SSH Key already exists.");
				}
			}
			$v_key = quoteshellarg($v_key_input);
		}
	}

	// Optional restrictions, saved as authorized_keys options in front of the key.
	// v-add-user-ssh-key validates them again, these checks give clearer messages.
	$v_from = trim($_POST["v_from"] ?? "");
	$v_restrict = !empty($_POST["v_restrict"]) ? "yes" : "";
	$v_expiry = trim($_POST["v_expiry"] ?? "");
	$v_key_options = [];
	if ($v_from !== "") {
		// Accept commas and/or spaces between the entries
		$from_list = preg_split("/[\s,]+/", $v_from, -1, PREG_SPLIT_NO_EMPTY);
		foreach ($from_list as $from_entry) {
			// A network range needs a prefix up to 32 (IPv4) or 128 (IPv6), no wildcards
			if (
				!preg_match(
					'/^!?[A-Za-z0-9.:*?_-]+(?:\/([0-9]{1,3}))?$/',
					$from_entry,
					$from_match,
				) ||
				(isset($from_match[1]) &&
					(strpbrk($from_entry, "*?") !== false ||
						(int) $from_match[1] > (str_contains($from_entry, ":") ? 128 : 32)))
			) {
				$_SESSION["error_msg"] ??= sprintf(
					_("Invalid IP address, network or host name in Allow from: %s"),
					$from_entry,
				);
			}
		}
		$v_from = implode(", ", $from_list);
		$v_key_options[] = 'from="' . implode(",", $from_list) . '"';
	}
	if ($v_restrict === "yes") {
		$v_key_options[] = "restrict";
	}
	if ($v_expiry !== "") {
		// <input type="date"> sends YYYY-MM-DD
		if (
			preg_match("/^(\d{4})-(\d{2})-(\d{2})$/", $v_expiry, $expiry_match) &&
			checkdate((int) $expiry_match[2], (int) $expiry_match[3], (int) $expiry_match[1])
		) {
			$v_key_options[] =
				'expiry-time="' . $expiry_match[1] . $expiry_match[2] . $expiry_match[3] . '"';
		} else {
			$_SESSION["error_msg"] ??= _("Please enter the expiry date as YYYY-MM-DD.");
		}
	}
	// Restrictions from the form can't be combined with options pasted in front of the key
	if (
		!empty($v_key_options) &&
		empty($_SESSION["error_msg"]) &&
		!preg_match(
			"/^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s/",
			trim($_POST["v_key"]),
		)
	) {
		$_SESSION["error_msg"] = _(
			"The SSH key already has options in front of it. Remove them or leave the restrictions empty.",
		);
	}

	if (empty($_SESSION["error_msg"])) {
		$v_key_options_arg = empty($v_key_options)
			? ""
			: " " . quoteshellarg(implode(",", $v_key_options));
		exec(
			HESTIA_CMD . "v-add-user-ssh-key " . $user . " " . $v_key . $v_key_options_arg,
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
	}
	unset($output);
	// Flush field values on success
	if (empty($_SESSION["error_msg"])) {
		$_SESSION["ok_msg"] = _("SSH Key has been created successfully.");
	}
}
if (empty($v_key)) {
	$v_key = "";
}
$v_from ??= "";
$v_restrict ??= "";
$v_expiry ??= "";
render_page($user, $TAB, "add_key");

// Flush session messages
unset($_SESSION["error_msg"]);
unset($_SESSION["ok_msg"]);
