from flask import Flask, jsonify, Response, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
import base64
import re
import subprocess
import os
import json
import time
import logging
import traceback
import threading
import P3DX_SDK
from lib.config import config
from lib import immudb_client
from lib import direct_upload
from enclave.enclave_direct_upload import UploadError, MAX_CHUNK_BYTES


app = Flask(__name__)

# Enable CORS for all routes with configuration from config.yml
CORS(app, 
     resources={
         r"/*": {
             "origins": config.cors.origins,
             "methods": config.cors.methods,
             "allow_headers": config.cors.allow_headers,
             "expose_headers": config.cors.expose_headers,
             "supports_credentials": config.cors.supports_credentials,
             "max_age": config.cors.max_age
         }
     },
     supports_credentials=True)


# Default state when application is not running
def _bootstrap_measurement():
    """Extend PCR15 with the enclave-manager code hash at startup.

    A reboot resets every PCR to zero, and PCR15 is what the middleware checks
    to decide this node is running the code it expects. So it has to be measured
    before anything asks this enclave to attest — which, under RA-TLS, is the
    moment a dispatch arrives rather than something the operator schedules.

    The key no longer depends on this. Keys are per-run and unsealed now, so a
    failure here costs attestation, not access to data. Idempotent: a no-op once
    PCR15 is non-zero.
    """
    try:
        P3DX_SDK.measure_enclave_manager_code_vtpm()
    except Exception as e:
        # Not fatal — the node still serves /enclave/state and reports itself
        # unhealthy — but the middleware will refuse to dispatch to it, because
        # its PCR15 will not match the published reference values.
        print(f"CRITICAL: PCR15 measurement failed at startup: {e}. "
              f"The middleware will refuse to dispatch work to this node.")


_bootstrap_measurement()


def _bootstrap_ner_then_ratls():
    _bootstrap_ner_key()
    _bootstrap_ratls()
    _bootstrap_ner_local_socket()


def _bootstrap_ner_local_socket():
    """k-anon nodes (2026-11-23): the Unix socket through which the DICOM
    container reaches the NER TEE (lib/ner_local_socket.py). Never raises; if
    it doesn't open, DICOM runs without shared NER, as before."""
    if _is_ner_node():
        return
    try:
        from lib import ner_local_socket
        ner_local_socket.start()
    except Exception as e:
        print(f"NER local socket could not start: {e}", flush=True)


def _bootstrap_ratls():
    """Bring the RA-TLS listener up at startup if a certificate survived.

    Deferred to a timer rather than run inline: `start_ratls_listener` is defined
    further down this module. Restarting the *service* (as opposed to running a
    fresh deploy) should still get the listener back, or the node would sit there
    healthy-looking and unable to receive a key until someone deployed to it.
    """
    try:
        start_ratls_listener()
    except Exception as e:
        print(f"RA-TLS listener could not start at boot: {e}", flush=True)


threading.Timer(0.5, _bootstrap_ner_then_ratls).start()


state = {
    "step": 0,
    "maxSteps": 11,
    "title": "Inactive",
    "description": "Inactive",
    # Scheduler's job id for the run currently in flight. Lets a status poll
    # arriving just after a previous job finished be told apart from this job's
    # own status — the hazard of a singleton status endpoint.
    "job_id": "",
}


# Flag to track if application is running
is_app_running = False



# Removed after_request handler - flask-cors already handles CORS headers
# Adding duplicate headers causes "multiple values" error



# DEPLOY: Deploys the TEE enclave
@app.route("/enclave/deploy", methods=["POST"])
def deploy_enclave():
    jwt_file_path = config.get_path('jwt_response')
    subprocess.run(["sudo", "rm", "-rf", jwt_file_path], check=False, capture_output=True)
    
    print("STARTING deploy")
    global is_app_running, stored_bundle
    
    if is_app_running:
        print("Previous deployment detected. Restarting service to reset state...")
        try:
            P3DX_SDK.restart_enclave_manager()

            time.sleep(3)
            is_app_running = False
            stored_bundle = None
        except Exception as e:
            print(f"Warning: Failed to restart service: {str(e)}")
            response = {
                "title": "Error",
                "description": f"Previous deployment detected but failed to restart service: {str(e)}"
            }
            return jsonify(response), 500
    
    stored_bundle = None

    content = request.json if request.json else {}
    compose_url = content.get("compose_url")
    job_id = str(content.get("job_id", "") or "")

    # Remembered for the bundle upload that follows: the compose URL is the
    # only thing this process is told about the job's application, and a DP
    # job must not be allowed a folder upload (see stage_for_pipeline).
    global current_compose_url
    current_compose_url = compose_url

    if not compose_url:
        return jsonify({
            "title": "Error",
            "description": "compose_url is required in request payload"
        }), 400

    # job_id reaches a shell command line below, so constrain it to a UUID.
    # compose_url is quoted with repr(); this gets the same discipline rather
    # than relying on it.
    if job_id and not re.fullmatch(r"[0-9a-fA-F-]{36}", job_id):
        return jsonify({
            "title": "Error",
            "description": "job_id must be a UUID"
        }), 400

    global state
    state = {
        "step": 1,
        "maxSteps": 11,
        "title": "Spawning Trusted Execution Environment (TEE)",
        "description": "Step 1",
        "job_id": job_id,
    }

    try:
        cmd = (f"python3 -u deploy_enclave.py {repr(compose_url)} {repr(job_id)} "
               f"2>&1 | systemd-cat -t tee-deployment")
        subprocess.Popen(
            ["sudo", "sh", "-c", cmd],
            cwd=config.base_dir
        )
        
        is_app_running = True
        response = {
            "title": "Success",
            "description": "Application execution has started."
        }
        return jsonify(response), 200
        
    except Exception as e:
        response = {
            "title": "Error",
            "description": f"Failed to start application: {str(e)}"
        }
        return jsonify(response), 500



stored_bundle = None

# compose_url of the most recent /enclave/deploy; see deploy_enclave().
current_compose_url = None

@app.route("/enclave/jwt", methods=["POST"])
def receive_jwt():
    try:
        content = request.json
        if not content or 'jwt' not in content:
            return jsonify({"error": "Missing jwt in request"}), 400
        return jsonify({"status": "success", "message": "JWT stored"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

def _jwt_expiry(token):
    """`exp` from a JWT payload, without verifying the signature.

    Safe here because this is our *own* token being reported for scheduling, not
    a credential being trusted: the middleware uses it only to avoid handing a
    browser a token that will fail validation. The browser does the real
    verification against MAA's JWKS.
    """
    try:
        payload_b64 = token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        return int(json.loads(base64.urlsafe_b64decode(payload_b64)).get("exp", 0))
    except Exception:
        return 0


@app.route("/enclave/identity", methods=["GET"])
def get_identity():
    """Everything the scheduler needs to route work to this enclave.

    Polled every ~30s per TEE, so it stays cache-only: read the files already on
    disk, do no TPM work, run no attestation. `/enclave/jwt/fresh` is the
    expensive path and the scheduler calls it deliberately, only when a token is
    close to expiring and no job is running.

    The public key is returned in the same bare-base64 form the attestation
    client payload carries, so the middleware's fingerprint of it matches the
    one derived from the token.
    """
    try:
        public_key_path = config.get_path('public_key')
        if not os.path.exists(public_key_path):
            return jsonify({
                "title": "Not ready",
                "description": "No keypair yet; the enclave has not completed startup.",
            }), 503

        with open(public_key_path, "r") as f:
            public_key = f.read().strip()

        jwt_token, jwt_exp = "", 0
        jwt_file_path = config.get_path('jwt_response')
        if os.path.exists(jwt_file_path):
            with open(jwt_file_path, "r") as f:
                jwt_token = f.read().strip()
            jwt_exp = _jwt_expiry(jwt_token)

        image_digest = ""
        image_hash_path = config.get_path('image_hash')
        if os.path.exists(image_hash_path):
            with open(image_hash_path, "r") as f:
                image_digest = f.read().strip()

        return jsonify({
            "tee_id": os.getenv("TEE_ID", ""),
            "public_key_pem": public_key,
            "key_fingerprint": P3DX_SDK.public_key_fingerprint(),
            "maa_jwt": jwt_token,
            "jwt_exp": jwt_exp,
            "image_digest": image_digest,
            "job_id": state.get("job_id", ""),
            "step": state.get("step", 0),
            # The middleware no longer routes by key fingerprint — it attests at
            # dispatch and takes the key from the token — but this still tells an
            # operator whether the node is ready to receive one.
            "ratls_port": ratls_server_port(),
        }), 200
    except Exception as e:
        print(f"Identity lookup failed: {e}")
        return jsonify({"title": "Error", "description": str(e)}), 500


# ── RA-TLS key delivery ───────────────────────────────────────────────────────
#
# /enclave/key/rotate used to live here. It is gone along with the rest of the
# long-lived-key machinery: a key that exists for exactly one run has nothing to
# rotate. What replaces it is the pair of handlers below, which are served *not*
# by this Flask app but by the TLS listener in enclave/ratls_server.py, on a
# certificate carrying this run's key.
#
# They are defined here because they need the job state this module owns.

#: Data keys deposited for jobs, in memory only. Never written to disk: the
#: whole reason the middleware will hand these over in the clear is that they
#: live inside an attested enclave for the length of one run.
_job_keys = {}
_job_keys_lock = threading.Lock()


def _ratls_attest(nonce):
    """Mint an attestation for a nonce derived from the caller's TLS channel."""
    return P3DX_SDK.mint_attestation(nonce)


def _ratls_receive_key(job_id, data_key, output_key):
    """Accept a job's data key from the attested middleware."""
    with _job_keys_lock:
        _job_keys[job_id] = {"data_key": data_key, "output_key": output_key}
    # Deliberately logs the job id and nothing else. There is exactly one thing
    # in this function worth not printing.
    print(f"RA-TLS: accepted data key for job {job_id}", flush=True)


def get_job_key(job_id):
    """The data key for a job, or None. For the pipeline to pick up."""
    with _job_keys_lock:
        return _job_keys.get(job_id)


def drop_job_key(job_id):
    """Forget a job's key once the run is done."""
    with _job_keys_lock:
        _job_keys.pop(job_id, None)


#: The running listener, so a new deploy can replace it. A per-run key means a
#: per-run certificate, and a listener still holding the previous run's
#: certificate would present a key the current attestation does not name — the
#: middleware would refuse it, correctly, and the node would look broken.
_ratls_server = None
_ratls_lock = threading.Lock()


def _is_ner_node():
    """The NER TEE (2026-11-22) runs this same code with NODE_ROLE=ner set in
    its systemd unit. k-anon nodes leave it unset and behave exactly as before."""
    return os.getenv("NODE_ROLE", "").strip().lower() == "ner"


def _ner_hooks():
    if not _is_ner_node():
        return {}
    from lib import ner_runner
    return {"ner_run": ner_runner.run,
            "ner_spans": ner_runner.spans,  # 2026-11-23: DICOM span requests
            "scratch_dir": getattr(config.paths, "scratch_dir", None)}


def _bootstrap_ner_key():
    """A NER node never receives a job dispatch, which is where a k-anon node
    gets its per-run keypair. So it makes one at startup (after PCR15 has been
    measured, which _bootstrap_measurement did at import)."""
    if not _is_ner_node():
        # Every node: refresh the PCR snapshot tokens carry, so the first token
        # after a reboot reports this boot's PCR15, not the previous boot's.
        # (A deploy refreshes it again, as before.)
        try:
            P3DX_SDK.snapshot_pcr_values()
        except Exception as e:
            print(f"Could not snapshot PCR values at startup: {e}", flush=True)
        return
    cert = os.path.join(config.paths.keys_dir, "tls_cert.pem")
    if not os.path.exists(cert):
        try:
            P3DX_SDK.generate_and_save_key_pair()
            print("NER node: generated its per-run keypair and certificate", flush=True)
        except Exception as e:
            print(f"NER node: could not generate a keypair: {e}", flush=True)
    # The PCR snapshot (with PCR15, the code measurement) that tokens carry.
    # A k-anon node writes it during a deploy; a NER node never deploys.
    try:
        P3DX_SDK.snapshot_pcr_values()
    except Exception as e:
        print(f"NER node: could not snapshot PCR values: {e}", flush=True)


def ratls_server_port():
    return ratls_server_module_port() if _ratls_server else 0


def ratls_server_module_port():
    from enclave import ratls_server
    return ratls_server.PORT


def start_ratls_listener():
    """(Re)serve the RA-TLS endpoints on this run's certificate.

    Called at startup and again after every deploy, because the certificate
    changes with the keypair. Shutting the old one down first is not optional:
    the port would otherwise stay bound by a listener serving a stale key.
    """
    global _ratls_server
    from enclave import ratls_server

    cert = os.path.join(config.paths.keys_dir, "tls_cert.pem")
    key = config.get_path('private_key')
    if not (os.path.exists(cert) and os.path.exists(key)):
        print("RA-TLS listener not started: no per-run certificate yet", flush=True)
        return None

    with _ratls_lock:
        if _ratls_server is not None:
            try:
                _ratls_server.shutdown()
                _ratls_server.server_close()
            except Exception as e:
                print(f"RA-TLS: could not stop the previous listener: {e}", flush=True)
            _ratls_server = None
        try:
            _ratls_server = ratls_server.serve(
                cert, key, _ratls_attest, _ratls_receive_key,
                **_ner_hooks(),
            )
        except OSError as e:
            # Worth being loud: without this listener the node cannot receive a
            # key and every dispatch to it will fail with a connection error
            # that looks like a network problem.
            print(f"CRITICAL: RA-TLS listener failed to start: {e}", flush=True)
        return _ratls_server


@app.route("/enclave/ratls/reload", methods=["POST"])
def reload_ratls():
    """Restart the listener on the certificate just generated by a deploy.

    Called by deploy_enclave.py, which runs as a separate process and so cannot
    touch this one's listener directly. Refused from anywhere but this machine:
    it is a control operation, and it would let a remote caller drop the node's
    ability to receive keys.
    """
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"title": "Forbidden",
                        "description": "Host-internal endpoint."}), 403
    server = start_ratls_listener()
    return jsonify({"status": "listening" if server else "unavailable"}), 200


@app.route("/enclave/jwt", methods=["GET"])
def get_jwt():
    print("Fetching JWT token...")
    jwt_file_path = config.get_path('jwt_response')
    
    if not os.path.exists(jwt_file_path):
        response = {
            "title": "Error: JWT not found",
            "description": "JWT token not available yet. Deployment in progress..."
        }
        return jsonify(response), 404
    
    try:
        result = subprocess.run(
            ['sudo', 'chmod', '644', jwt_file_path],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        
        with open(jwt_file_path, "r") as f:
            jwt_token = f.read().strip()
        
        if not jwt_token:
            response = {
                "title": "Error: Empty JWT",
                "description": "JWT token file is empty."
            }
            return jsonify(response), 404
        
        print(f"JWT token retrieved successfully (length: {len(jwt_token)})")
        
        response = {
            "title": "Success",
            "jwt": jwt_token
        }
        return jsonify(response), 200
        
    except subprocess.CalledProcessError as e:
        response = {
            "title": "Error: Permission denied",
            "description": f"Failed to set file permissions: {e.stderr.decode() if e.stderr else str(e)}"
        }
        return jsonify(response), 500
        
    except Exception as e:
        response = {
            "title": "Error reading JWT",
            "description": f"Failed to read JWT token: {str(e)}"
        }
        return jsonify(response), 500



# GET FRESH JWT: Returns a fresh JWT token
@app.route("/enclave/jwt/fresh", methods=["GET"])
def get_fresh_jwt():
    """Generate a fresh JWT token by deleting old JWT and executing guest attestation.
    
    Returns:
        JSON response with newly generated JWT token or error details.
    """
    print("Generating fresh JWT token...")
    
    jwt_file_path = config.get_path('jwt_response')
    keys_dir = config.paths.keys_dir
    
    original_cwd = os.getcwd()
    
    try:
        os.chdir(config.base_dir)
        os.makedirs(keys_dir, exist_ok=True)
        
        subprocess.run(
            ["sudo", "chown", "-R", f"{config.user}:{config.user}", keys_dir],
            check=False,
            capture_output=True
        )
        # 0700 on the directory only — never `-R`, which would flatten the
        # per-file modes generate_and_save_key_pair() sets (0600 on the sealed
        # blobs, 0644 on the public key).
        #
        # This used to be `-R 755`, i.e. world-readable. That was already bad and
        # became indefensible once the keypair started outliving a single deploy:
        # a long-lived private key readable by every local account is a standing
        # exposure, not a momentary one.
        subprocess.run(
            ["sudo", "chmod", "700", keys_dir],
            check=False,
            capture_output=True
        )


        if os.path.exists(jwt_file_path):
            subprocess.run(
                ["sudo", "rm", "-rf", jwt_file_path],
                check=False,
                capture_output=True
            )
            print("Old JWT file deleted")
        
        # PCR15 must be extended BEFORE the keypair is created or used: the KEK
        # protecting the private key is sealed against PCR15's value, so sealing
        # while it still reads zero would produce a blob that stops unsealing the
        # moment the code is measured. Idempotent — a no-op once extended.
        try:
            P3DX_SDK.measure_enclave_manager_code_vtpm()
            print("Enclave manager code hash measured successfully")
            
            # Measure Docker image
            # link = P3DX_SDK.extract_docker_image_from_compose()
            # P3DX_SDK.measureDockervTPM(link)
            # print("Application image hash measured successfully")
        except Exception as e:
            print(f"Warning: Failed to measure code/image: {str(e)}")

        # Only now — with PCR15 holding the code hash — is it safe to create or
        # reuse the sealed keypair. This is a no-op when one already exists,
        # which is the normal case: the key is long-lived and outlives deploys.
        P3DX_SDK.generate_and_save_key_pair()

        # new nonce generated every time a fresh endpoint is hit
        print("Generating fresh deployment nonce...")
        nonce = P3DX_SDK.generate_nonce()                  
        P3DX_SDK.save_nonce(nonce)
        P3DX_SDK.extend_nonce_to_pcr8(nonce)
        print(f"Generated deployment nonce: {nonce}")

        print("Executing guest attestation to generate new JWT...")
        P3DX_SDK.execute_guest_attestation()
        
        subprocess.run(
            ["sudo", "chown", f"{config.user}:{config.user}", jwt_file_path],
            check=False,
            capture_output=True
        )
        subprocess.run(
            ['sudo', 'chmod', '644', jwt_file_path],
            check=False,
            capture_output=True
        )
        
        with open(jwt_file_path, "r") as f:
            jwt_token = f.read().strip()
        
        if not jwt_token:
            response = {
                "title": "Error: Empty JWT",
                "description": "JWT token file is empty after generation."
            }
            return jsonify(response), 500
        
        print(f"Fresh JWT token generated successfully (length: {len(jwt_token)})")
        
        response = {
            "title": "Success",
            "jwt": jwt_token
        }
        return jsonify(response), 200
        
    except RuntimeError as e:
        response = {
            "title": "Error: JWT generation failed",
            "description": str(e)
        }
        return jsonify(response), 500
        
    except Exception as e:
        print(f"Unexpected error generating JWT: {str(e)}")
        response = {
            "title": "Error: JWT generation failed",
            "description": f"Failed to generate JWT token: {str(e)}"
        }
        return jsonify(response), 500
        
    finally:
        os.chdir(original_cwd)

# GET BUNDLE: Returns the encrypted bundle for polling
@app.route("/enclave/bundle", methods=["GET"])
def get_bundle():
    global stored_bundle
    
    bundle_file = config.get_path('encrypted_bundle')
    if os.path.exists(bundle_file):
        try:
            with open(bundle_file, 'r') as f:
                stored_bundle = json.load(f)
        except Exception:
            pass
    
    if stored_bundle:
        return jsonify({"bundle": stored_bundle}), 200
    else:
        return jsonify({"error": "Bundle not found"}), 404


@app.route("/enclave/bundle/upload", methods=["POST"])
def upload_encrypted_bundle():
    print("Receiving encrypted bundle...")
    
    try:
        content = request.json
        
        if not content:
            response = {
                "title": "Error",
                "description": "No data received"
            }
            return jsonify(response), 400

        # Direct-upload ownership check. This is the ONLY point in the whole
        # deploy flow where the bundle-uploader's X-User-Sub (available on
        # this request) and the UploadManager singleton (which holds the
        # /init session's user_sub, in this process's memory only) are both
        # available at once. deploy_enclave.py, which later decrypts and
        # actually uses this bundle, runs as a separate subprocess with no
        # access to that in-memory state — if the check does not happen here,
        # it can never happen at all, and a forged dataset_ref would go
        # unchecked all the way to step 9.
        try:
            dataset_ref = _peek_bundle_blob_url(content)
        except Exception as e:
            return jsonify({
                "title": "Error",
                "description": f"Could not read bundle payload: {e}"
            }), 400

        if dataset_ref and dataset_ref.startswith("enclave://upload/"):
            sub = _caller_user_sub()
            if not sub:
                return jsonify({
                    "title": "Error",
                    "description": "Missing authenticated caller identity"
                }), 401
            try:
                direct_upload.stage_for_pipeline(
                    sub, dataset_ref,
                    application=P3DX_SDK.application_from_compose_url(current_compose_url),
                )
            except UploadError as e:
                return jsonify({"title": "Error", "description": e.description}), e.status

        bundle_dir = config.paths.bundle_dir
        os.makedirs(bundle_dir, exist_ok=True)
        
        global stored_bundle
        stored_bundle = content
        
        output_file = config.get_path('encrypted_bundle')
        
        with open(output_file, 'w') as f:
            json.dump(content, f, indent=2)
        
        os.chmod(output_file, 0o644)
        
        print(f"Encrypted bundle saved to {output_file}")
        print(f"File size: {os.path.getsize(output_file)} bytes")
        
        response = {
            "title": "Success",
            "description": f"Encrypted bundle saved successfully",
            "file_path": output_file,
            "file_size": os.path.getsize(output_file)
        }
        return jsonify(response), 200
        
    except Exception as e:
        print(f"Error saving encrypted bundle: {str(e)}")
        response = {
            "title": "Error",
            "description": f"Failed to save encrypted bundle: {str(e)}"
        }
        return jsonify(response), 500



# INFERENCE: Returns the inference as a JSON object
@app.route("/enclave/inference", methods=["GET"])
def get_inference():
    print("Fetching inference...")
    logger = logging.getLogger()
    logging.debug('STARTING INFERENCE')
    
    global state
    
    if state["step"] != 5:
        response = {
            "title": "Error: App execution incomplete",
            "description": "No inference output found. Current step: " + str(state["step"])
        }
        return jsonify(response), 403


    output_file = config.get_path('status')
    
    if os.path.exists(output_file):
        try:
            result = subprocess.run(
                ['sudo', 'chmod', '644', output_file], 
                check=True, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE
            )
            
            if result.returncode == 0:
                print(f"Successfully set permissions on file: {output_file}")
            else:
                print(f"Failed to set permissions. Error: {result.stderr.decode()}")
                
        except subprocess.CalledProcessError as e:
            print(f"Error executing sudo chmod: {e.stderr.decode()}")
    else:
        print(f"File not found: {output_file}")


    if os.path.isfile(output_file):
        with open(output_file, "r") as f:
            content = f.read()
        
        print(f"Inference file read successfully (size: {len(content)} bytes)")
        
        response = app.response_class(
            response=content,
            mimetype="application/json"
        )
        return response
    else:
        response = {
            "title": "Error: No Inference Output",
            "description": "Inference file does not exist at " + output_file
        }
        return jsonify(response), 403



# SETSTATE: Sets the state of the enclave
@app.route("/enclave/setstate", methods=["POST"])
def setState():
    global state
    global is_app_running
    print("In /enclave/setstate...")
    
    content = request.json
    if not content or "state" not in content:
        return jsonify({"status": "error", "message": "Missing 'state' in request body"}), 400
    
    state = content["state"]
    
    print(f"State updated - Step {state['step']}/{state['maxSteps']}: {state['title']}")
    
    if state["step"] == 11:
        is_app_running = False
        print("Deployment completed, resetting is_app_running flag")
    
    response = app.response_class(
        response='{"status": "ok"}', 
        status=200, 
        mimetype="application/json"
    )
    return response



# STATE: Returns the current state of the enclave
@app.route("/enclave/state", methods=["GET"])
def get_state():
    global state
    response = {
        "step": state.get("step", 0),
        "maxSteps": state.get("maxSteps", 11),
        "title": state.get("title", "Inactive"),
        "description": state.get("description", "Inactive"),
        "job_id": state.get("job_id", ""),
    }
    print(f"State requested - Step {response['step']}/{response['maxSteps']}")
    return jsonify(response)


# STATUS: Returns application status
@app.route("/enclave/status", methods=["GET"])
def get_app_status_endpoint():
    """Poll endpoint for application status.
    
    Returns status.json content
    """
    print("Fetching application status...")
    
    try:
        status_response = P3DX_SDK.get_app_status()
        return jsonify(status_response), 200
            
    except Exception as e:
        print(f"Error fetching status: {str(e)}")
        return jsonify({
            "status": "error",
            "error": {
                "code": "ENDPOINT_ERROR",
                "message": "Failed to fetch status",
                "details": str(e)
            }
        }), 500


# ---------------------------------------------------------------------------
# Direct dataset upload (chunked, browser-encrypted; see
# backend-changes-direct-upload.md and enclave/enclave_direct_upload.py)
# ---------------------------------------------------------------------------

def _caller_user_sub():
    """The caller's JWT `sub`, decoded by the middleware and forwarded as
    X-User-Sub. Trusted as-is, with no independent verification here — that is
    a deliberate, narrow trust boundary, not an oversight:

    - The middleware ALWAYS overwrites any client-supplied X-User-Sub with the
      value it decoded from the caller's verified Bearer JWT; a client cannot
      set or spoof it.
    - This host is network-restricted to only accept traffic from the
      middleware, so an arbitrary caller cannot reach this endpoint directly
      to forge the header in the first place.
    - Missing/unauthenticated requests get a 401 at the middleware, before
      anything is forwarded — so a genuinely missing header here indicates the
      network restriction has failed or is being tested around, not a normal
      client error. Treat it as unauthenticated rather than falling back to a
      shared "anonymous" identity, which would silently break the per-user
      session isolation (MAX_CONCURRENT_SESSIONS_PER_USER) this whole feature
      depends on.

    If the network-restriction assumption ever changes, the fix is mTLS with
    identity derived from the client certificate, not a header — see
    backend-changes-direct-upload.md.
    """
    return request.headers.get("X-User-Sub", "")


def _upload_error_response(exc):
    return jsonify({"title": "Error", "description": exc.description}), exc.status


def _require_user_sub():
    sub = _caller_user_sub()
    if not sub:
        raise UploadError(401, "Missing authenticated caller identity")
    return sub


@app.route("/enclave/upload/init", methods=["POST"])
def upload_init():
    try:
        sub = _require_user_sub()
        manager = direct_upload.get_manager()
        body = request.get_json(silent=True)
        if body is None:
            raise UploadError(400, "Request body must be JSON")
        result = manager.init(sub, body)
        return jsonify(result), 201
    except UploadError as e:
        return _upload_error_response(e)
    except (KeyError, ValueError, TypeError) as e:
        return jsonify({"title": "Error", "description": f"Malformed request: {e}"}), 400


def _expected_chunk_ciphertext_bytes(manager, sub, upload_id, index):
    """
    Look up how many ciphertext bytes this chunk SHOULD be, from the session
    the caller already established at /init — chunk_size for every chunk
    but the last, (total_bytes - index*chunk_size) for the last, plus the
    16-byte GCM tag. Knowing this lets the streaming read path preallocate
    exactly, like the Content-Length path does, instead of growing a
    bytearray to EOF.

    Returns None if the session is unknown, owned by someone else, already
    completed, or the index is out of range — in every one of those cases
    _read_chunk_body() falls back to its bounded-growth path, and
    manager.put_chunk() below still performs the real ownership/validity
    check and raises the correct (identical, non-oracle) error. This lookup
    must never become a way to learn something about a session before that
    real check runs.
    """
    session = manager._sessions.get(upload_id)  # noqa: SLF001 -- see stage_for_pipeline() for why
    if session is None or session.user_sub != sub or session.completed:
        return None
    if not 0 <= index < session.total_chunks:
        return None
    plaintext_len = (
        session.chunk_size if index < session.total_chunks - 1
        else session.total_bytes - index * session.chunk_size
    )
    return plaintext_len + 16  # AES-GCM tag


def _read_chunk_body(expected_bytes=None):
    """
    Read the chunk PUT body, handling both wire encodings a real client can
    use — and real chunked-uploader traffic here is ALWAYS the second one:

    - Content-Length present (e.g. a client that buffers and computes the
      length up front): preallocate a single exact-size buffer and read
      into it directly.
    - Content-Length absent, Transfer-Encoding: chunked: the length is
      genuinely unknown from the HTTP layer alone — that is what chunked
      encoding means, not a missing header to reject. But the session
      already knows how big this specific chunk should be (see
      _expected_chunk_ciphertext_bytes), so we preallocate against THAT
      instead of growing a bytearray to EOF. This matters because
      AESGCM.decrypt already holds ciphertext + plaintext simultaneously —
      ~128 MiB at a 64 MiB chunk, the documented AEAD floor. A doubling
      bytearray on top of that would add a further transient 1.5-2x of the
      ciphertext: the one place this handler could exceed the design doc's
      memory budget without it being obvious.
    - Only when the expected size genuinely can't be determined (unknown or
      foreign upload_id) does this fall back to growing a bounded buffer to
      EOF — manager.put_chunk() still performs the real ownership check
      immediately afterward and raises the correct error either way.

    In every case the total is bounded by MAX_CHUNK_BYTES.
    """
    stream = request.stream
    content_length = request.content_length

    if content_length:
        if content_length > MAX_CHUNK_BYTES:
            raise UploadError(413, "Chunk exceeds the negotiated chunk size")
        buf = bytearray(content_length)
        view = memoryview(buf)
        read_total = 0
        while read_total < content_length:
            piece = stream.read(min(65536, content_length - read_total))
            if not piece:
                break
            n = len(piece)
            view[read_total:read_total + n] = piece
            read_total += n
        if read_total != content_length:
            raise UploadError(400, "Chunk body shorter than declared Content-Length")
        return bytes(buf)

    if expected_bytes is not None and 0 < expected_bytes <= MAX_CHUNK_BYTES:
        buf = bytearray(expected_bytes)
        view = memoryview(buf)
        read_total = 0
        while read_total < expected_bytes:
            piece = stream.read(min(65536, expected_bytes - read_total))
            if not piece:
                break
            n = len(piece)
            view[read_total:read_total + n] = piece
            read_total += n
        if read_total != expected_bytes:
            raise UploadError(400, "Chunk body shorter than expected for this session")
        # Confirm nothing more is still arriving — a single extra byte read
        # means the sender is putting more than this chunk should contain.
        if stream.read(1):
            raise UploadError(413, "Chunk exceeds the negotiated chunk size")
        return bytes(buf)

    buf = bytearray()
    while True:
        piece = stream.read(65536)
        if not piece:
            break
        buf.extend(piece)
        if len(buf) > MAX_CHUNK_BYTES:
            raise UploadError(413, "Chunk exceeds the negotiated chunk size")
    if not buf:
        raise UploadError(400, "Empty chunk body")
    return bytes(buf)


@app.route("/enclave/upload/<upload_id>/chunk/<int:index>", methods=["PUT"])
def upload_chunk(upload_id, index):
    try:
        sub = _require_user_sub()
        manager = direct_upload.get_manager()

        expected_bytes = _expected_chunk_ciphertext_bytes(manager, sub, upload_id, index)
        body = _read_chunk_body(expected_bytes)
        digest = request.headers.get("X-Chunk-SHA256", "")
        result = manager.put_chunk(sub, upload_id, index, body, digest)
        return jsonify(result), 200
    except UploadError as e:
        return _upload_error_response(e)
    except (KeyError, ValueError, TypeError) as e:
        return jsonify({"title": "Error", "description": f"Malformed request: {e}"}), 400


@app.route("/enclave/upload/<upload_id>/status", methods=["GET"])
def upload_status(upload_id):
    try:
        sub = _require_user_sub()
        manager = direct_upload.get_manager()
        return jsonify(manager.status(sub, upload_id)), 200
    except UploadError as e:
        return _upload_error_response(e)


@app.route("/enclave/upload/<upload_id>/complete", methods=["POST"])
def upload_complete(upload_id):
    try:
        sub = _require_user_sub()
        manager = direct_upload.get_manager()
        body = request.get_json(silent=True)
        if body is None:
            raise UploadError(400, "Request body must be JSON")
        # `chunk_digest_root` is the accurate name; `plaintext_sha256` is the
        # older one for the same value and is still accepted so an existing
        # client is not broken by the rename.
        digest_root = body.get("chunk_digest_root") or body.get("plaintext_sha256") or ""
        result = manager.complete(sub, upload_id, str(digest_root))
        return jsonify(result), 200
    except UploadError as e:
        return _upload_error_response(e)
    except (KeyError, ValueError, TypeError) as e:
        return jsonify({"title": "Error", "description": f"Malformed request: {e}"}), 400


@app.route("/enclave/upload/<upload_id>", methods=["DELETE"])
def upload_delete(upload_id):
    try:
        sub = _require_user_sub()
        manager = direct_upload.get_manager()
        manager.delete(sub, upload_id)
        return jsonify({"title": "ok", "description": "deleted"}), 200
    except UploadError as e:
        return _upload_error_response(e)


def _peek_bundle_blob_url(content):
    """
    Decrypt just the blobUrl field of an uploaded bundle, without touching
    encryptedFiles/config and without writing anything to disk. Used only to
    detect the enclave://upload/ sentinel early enough to run the ownership
    check in upload_encrypted_bundle() before the bundle is even saved.

    Reuses the same decrypt_rsa_wrapped_key / decrypt_fernet_token functions
    Bundle/decryption.py already uses for the full bundle decrypt later — in
    particular the same (deliberately spec-swapped) Fernet key-half ordering,
    so this agrees with the real decrypt rather than risking a second,
    subtly-different implementation of the same non-standard scheme.

    Returns None if the bundle has no encryptedUrls.blobUrl to peek at.
    """
    bundle = content.get('bundle', content) if isinstance(content, dict) else {}
    payload = bundle.get('payload', {}) if isinstance(bundle, dict) else {}
    wrapped_key = payload.get('wrappedKey')
    blob_token = payload.get('encryptedUrls', {}).get('blobUrl')
    if not wrapped_key or not blob_token:
        return None
    from decryption import decrypt_rsa_wrapped_key, decrypt_fernet_token
    fernet_key = decrypt_rsa_wrapped_key(wrapped_key, P3DX_SDK.load_enclave_private_key_pem())
    return decrypt_fernet_token(blob_token, fernet_key).decode('utf-8')


def _require_loopback():
    """
    Restrict a route to callers on this same host. Used only for the
    finalize-output handoff from the deploy_enclave.py subprocess below — it
    is not part of the public API surface middleware proxies, and the caller
    has no X-User-Sub to check (the subprocess has no per-request user
    identity, same as the existing /enclave/setstate and /enclave/bundle GET
    routes it calls today).

    This assumes requests to this port either originate on this host or
    arrive through a local reverse proxy that preserves the real client
    address — if that assumption doesn't hold on the actual deployment
    topology, this check alone is not sufficient. The path-containment check
    in direct_upload.finalize_output() is the load-bearing defense regardless
    of how this route is reached.
    """
    if request.remote_addr not in ("127.0.0.1", "::1"):
        raise UploadError(403, "This endpoint is host-internal only")


@app.route("/internal/upload/<upload_id>/finalize-output", methods=["POST"])
def upload_finalize_output(upload_id):
    """
    Called by deploy_enclave.py (or the /run/*_pipeline background thread)
    once the pipeline has produced its result, so THIS process — the only one
    holding the browser's output_key in memory — can encrypt it into the
    SPIDROU1 container and upload it. The caller never receives the key
    itself, only this completion signal; see backend-changes-direct-upload.md
    §2.6 on why the key must never cross the process boundary.
    """
    try:
        _require_loopback()
        body = request.get_json(silent=True) or {}
        # output_key_check stays None when absent rather than becoming "":
        # finalize_output treats None as "the caller couldn't tell us" and any
        # string as a claim that must match, so coercing would turn a missing
        # field into a guaranteed mismatch.
        key_check = body.get("output_key_check")
        result = direct_upload.finalize_output(
            upload_id,
            output_path=str(body.get("output_path", "")),
            filename=str(body.get("filename", "output")),
            content_type=str(body.get("content_type", "application/octet-stream")),
            manifest=body.get("manifest"),
            output_key_check=str(key_check) if key_check is not None else None,
            folder=body.get("folder"),
            census_path=str(body["census_path"]) if body.get("census_path") else None,
        )
        return jsonify(result), 200
    except UploadError as e:
        return _upload_error_response(e)
    except (KeyError, ValueError, TypeError, OSError) as e:
        return jsonify({"title": "Error", "description": f"finalize-output failed: {e}"}), 400


@app.route("/internal/upload/<upload_id>/folder-output/<action>", methods=["POST"])
def upload_folder_output(upload_id, action):
    """
    The streamed output of a DICOM/image folder upload, driven by the deploy
    subprocess one member at a time (lib/direct_upload.folder_output_*). Host
    internal, like finalize-output, and for the same reason: only this process
    holds the browser's output key, so the container is sealed here while the
    subprocess only ever names files in the pipeline's output directory.
    """
    try:
        _require_loopback()
        body = request.get_json(silent=True) or {}
        if action == "begin":
            key_check = body.get("output_key_check")
            result = direct_upload.folder_output_begin(
                upload_id, filename=str(body.get("filename", "")),
                fmt=str(body.get("format", "")),
                output_key_check=str(key_check) if key_check is not None else None,
            )
        elif action == "member":
            result = direct_upload.folder_output_member(
                upload_id, body.get("output_path"), body.get("arcname"))
        elif action == "finish":
            result = direct_upload.folder_output_finish(upload_id, body.get("manifest"))
        elif action == "abort":
            direct_upload.folder_output_abort(upload_id)
            result = {"aborted": True}
        else:
            raise UploadError(404, f"unknown folder-output action '{action}'")
        return jsonify(result), 200
    except UploadError as e:
        return _upload_error_response(e)
    except Exception as e:
        # The stream is unusable after any failure; drop it so a retry starts clean.
        direct_upload.folder_output_abort(upload_id)
        return jsonify({"title": "Error",
                        "description": f"folder-output {action} failed: {type(e).__name__}: {e}"}), 500


# ---------------------------------------------------------------------------
# Pipeline helpers
# ---------------------------------------------------------------------------

def _run_pipeline_background(job_id: str, username: str, blob_url: str,
                              technique: str, run_config: dict,
                              session_id: str, started_at: str):
    """
    Background thread: execute the anonymisation pipeline, then write the
    completed/failed row to immuDB.

    Execution steps mirror deploy_enclave.py steps 9-11:
      1. Fetch & decrypt data from blob_url
      2. Write run_config as SKALD config, run Docker containers
      3. Encrypt & upload output
    """
    t0 = time.time()
    try:
        config_file_path = config.get_path('config_file')
        with open(config_file_path, 'r') as f:
            dp_config = json.load(f)

        # Merge caller-supplied run_config into the on-disk config so SKALD
        # picks up technique-specific parameters (k, epsilon, chunk_size, …)
        dp_config.update(run_config or {})
        dp_config["technique"] = technique
        # DICOM re-runs ignore SKALD technique fields; mark the format/operation
        # so the fetch/upload path uses the .dcm + SAS flow.
        if technique == "dicom_deidentify":
            dp_config["format"] = "dicom"
            dp_config.setdefault("operations", ["dicom_deidentify"])
        with open(config_file_path, 'w') as f:
            json.dump(dp_config, f, indent=2)

        P3DX_SDK.fetch_and_decrypt_data(config_file_path)
        P3DX_SDK.run_docker_containers()
        P3DX_SDK.encrypt_and_upload_output(config_file_path)

        # Derive output blob URL from the decrypted URLs written during fetch
        import pathlib
        urls_path = pathlib.Path(config.get_path('decrypted_urls'))
        output_blob_url = ""
        if urls_path.exists():
            with open(urls_path) as f:
                urls = json.load(f)
            # Without any query: this goes into the audit log.
            container = urls.get("outputContainerUrl", "").split("?")[0].rstrip("/")
            output_blob_url = f"{container}/pipeline.log.enc" if container else ""

        duration_ms = int((time.time() - t0) * 1000)
        immudb_client.write_run_complete(
            job_id=job_id,
            username=username,
            blob_url=blob_url,
            technique=technique,
            run_config=run_config,
            session_id=session_id,
            started_at=started_at,
            output_blob_url=output_blob_url,
            duration_ms=duration_ms,
        )
        print(f"Pipeline {technique} job {job_id} completed in {duration_ms}ms")

    except Exception as exc:
        duration_ms = int((time.time() - t0) * 1000)
        from lib.sas_mode import scrub
        print(f"Pipeline {technique} job {job_id} failed after {duration_ms}ms: {scrub(exc)}")
        print(scrub(traceback.format_exc()))
        immudb_client.write_run_fail(
            job_id=job_id,
            username=username,
            blob_url=blob_url,
            technique=technique,
            run_config=run_config,
            session_id=session_id,
            started_at=started_at,
            error_message=scrub(exc),
        )


def _start_pipeline(technique: str):
    """
    Common handler for all three pipeline endpoints.
    Validates the request, writes the 'running' immuDB row, spawns the
    background thread, and returns {run_id, status} immediately.

    Gated on the enclave being idle. These endpoints bypass the deploy path
    entirely — no attestation, no is_app_running check — and mutate the shared
    DPconfig.json and /tmp/tee_* directories that a scheduled job is using. On a
    single hand-driven enclave that was merely untidy; on a fleet node it is a
    way to corrupt someone else's run from outside the scheduler.
    """
    if is_app_running or 0 < state.get("step", 0) < 11:
        return jsonify({
            "title": "Busy",
            "description": "A job is running on this enclave; re-run endpoints are "
                           "disabled while it holds the shared input/output paths.",
        }), 409

    content = request.get_json(silent=True) or {}

    blob_url   = content.get("blob_url")
    username   = content.get("username", "")
    run_config = content.get("run_config", {})
    session_id = content.get("session_id", "")

    if not blob_url:
        return jsonify({"title": "Error", "description": "blob_url is required"}), 400

    from datetime import datetime, timezone
    started_at = datetime.now(timezone.utc).isoformat()

    job_id = immudb_client.write_run_start(
        username=username,
        blob_url=blob_url,
        technique=technique,
        run_config=run_config,
        session_id=session_id,
    )

    thread = threading.Thread(
        target=_run_pipeline_background,
        args=(job_id, username, blob_url, technique, run_config,
              session_id, started_at),
        daemon=True,
    )
    thread.start()

    return jsonify({
        "title":   "Started",
        "run_id":  job_id,
        "status":  "running",
        "technique": technique,
    }), 202


# ---------------------------------------------------------------------------
# Pipeline endpoints
# ---------------------------------------------------------------------------

@app.route("/run/k_anon_pipeline", methods=["POST"])
def run_k_anon_pipeline():
    return _start_pipeline("k_anonymisation")


@app.route("/run/dp_pipeline", methods=["POST"])
def run_dp_pipeline():
    return _start_pipeline("differential_privacy")


@app.route("/run/chunkanon_pipeline", methods=["POST"])
def run_chunkanon_pipeline():
    return _start_pipeline("chunk_anonymisation")


@app.route("/run/dicom_pipeline", methods=["POST"])
def run_dicom_pipeline():
    return _start_pipeline("dicom_deidentify")


# ---------------------------------------------------------------------------
# Run status endpoint (called by LLM VM to build chat context)
# ---------------------------------------------------------------------------

@app.route("/run/status", methods=["GET"])
def get_run_status():
    """
    GET /run/status?blob_url=<url>&username=<user>

    Queries run_history for the latest row matching blob_url (and optionally
    username) and returns it so the LLM VM can join session context.
    """
    blob_url = request.args.get("blob_url")
    username = request.args.get("username")

    if not blob_url:
        return jsonify({"title": "Error", "description": "blob_url query param required"}), 400

    record = immudb_client.get_latest_run(blob_url=blob_url, username=username or None)
    if record is None:
        return jsonify({"title": "Not Found", "description": "No run found for given blob_url"}), 404

    return jsonify(record), 200


# Error handler for critical errors that require service restart
@app.errorhandler(Exception)
def handle_critical_error(e):
    """Handle critical errors by restarting the service.
    
    Excludes:
    - HTTP exceptions (404, 400, etc.) - normal routing errors
    - PermissionError - file permission issues, should be handled in routes
    - OSError/IOError - file system errors, usually recoverable
    
    Only actual application crashes and unhandled exceptions trigger service restart.
    """
    # Skip HTTP exceptions - these are normal routing errors, not critical failures
    if isinstance(e, HTTPException):
        # Return proper JSON response with CORS headers for HTTP errors
        response = jsonify({
            "title": "Error",
            "description": f"{e.code} {e.name}: {e.description}"
        })
        response.status_code = e.code
        return response
    
    # Skip file permission and I/O errors - these are recoverable and should be handled in routes
    if isinstance(e, (PermissionError, OSError, IOError)):
        print(f"File system error (non-critical): {str(e)}")
        traceback.print_exc()
        response = jsonify({
            "title": "Error",
            "description": f"File system error: {str(e)}. Please check file permissions and try again."
        })
        response.status_code = 500
        return response
    
    # Only handle actual critical errors (unhandled exceptions, crashes, etc.)
    print(f"Critical error in manager: {str(e)}")
    traceback.print_exc()
    
    # Restart service on critical errors only
    # Use a flag to prevent infinite restart loops
    restart_attempted = False
    try:
        P3DX_SDK.restart_enclave_manager()
        restart_attempted = True
        print("Service restart initiated successfully")
    except Exception as restart_error:
        error_msg = str(restart_error) if restart_error else "Unknown error"
        print(f"Failed to restart service: {error_msg}")
    
    response = jsonify({
        "title": "Error",
        "description": f"Critical error occurred. {'Service restarting' if restart_attempted else 'Service restart failed'}: {str(e)}"
    })
    response.status_code = 500
    return response


if __name__ == "__main__":
    print("=" * 60)
    print("Starting Enclave Manager")
    print(f"Port: {config.service.port}")
    print("Endpoints available:")
    print("  - POST /enclave/deploy")
    print("  - GET  /enclave/jwt")
    print("  - GET  /enclave/state")
    print("  - POST /enclave/setstate")
    print("  - GET  /enclave/inference")
    print("  - GET  /enclave/status")
    print("  - POST /enclave/upload/init")
    print("  - PUT  /enclave/upload/<id>/chunk/<index>")
    print("  - GET  /enclave/upload/<id>/status")
    print("  - POST /enclave/upload/<id>/complete")
    print("  - DELETE /enclave/upload/<id>")
    print("  - POST /internal/upload/<id>/finalize-output (host-internal only)")
    print("  - POST /run/k_anon_pipeline")
    print("  - POST /run/dp_pipeline")
    print("  - POST /run/chunkanon_pipeline")
    print("  - POST /run/dicom_pipeline")
    print("  - GET  /run/status")
    print("=" * 60)
    app.run(host=config.service.host, port=config.service.port, debug=True)
