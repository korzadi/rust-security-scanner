# os.system(command)
# eval(user_input)
# requests.get(url, verify=False)
# pickle.loads(payload)

DOCSTRING = """
os.system(command)
eval(user_input)
verify=False
pickle.loads(data)
"""


def safe_run(command):
    result = subprocess.run(["git", "status"], shell=False, check=True)
    expression = "eval(user_input)"
    request = requests.get(url, verify=True)
    serialized = pickle.dumps(value)
    loaded = json.loads(payload)
    config = yaml.load(text, Loader=yaml.SafeLoader)
    return result, expression, request, serialized, loaded, config
