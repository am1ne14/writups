# Puzzle: the collaboration request nobody had to own

*Securinets CTF Quals 2025 · web*

`Puzzle` is a Flask application for writing articles with other users. The supplied source shows that `/data/` is restricted to administrators and contains the files needed to recover the flag. We start with registration and work toward an admin login through the collaboration feature.

The chain uses several authorization mistakes. We can choose an editor role, accept a request addressed to someone else, and read passwords through an editor-only profile API. The missing piece between those steps is the admin's UUID, the unique identifier used to select their profile.

> **Idea:** register as an editor, send a collaboration request to `admin`, accept that outgoing request as myself, use the resulting article to learn the admin UUID, then read the admin password and open the protected archive.

## The role the browser was not supposed to choose

The registration form sends `role=2` for an ordinary user. The `/confirm-register` endpoint accepts the role from the submitted form, however, and blocks only the admin role before checking its role map:

```python
role = request.form.get('role', '2')
role_map = {'1': 'editor', '2': 'user'}

if role == '0':
    return jsonify({'error': 'Admin registration is not allowed.'}), 403
```

Sending `role=1` with the username and email is enough to become an editor. Registration also creates a session, so the solver can continue without a separate login. The editor role grants access to `/users/<uuid>`, whose query includes the stored plaintext password:

```sql
SELECT uuid, username, email, phone_number, role, password
FROM users
WHERE uuid = ?
```

That endpoint checks the caller's role but does not restrict which user's UUID an editor can request. If we knew the admin UUID, we could read the admin password immediately. Knowing the username `admin` is not enough to call this endpoint, so the next step is to find its UUID through an article.

## Accepting a request addressed to somebody else

The seeded account is named `admin`. As an editor, I submit an article to `/publish` with `collaborator=admin`. This creates a pending collaboration request addressed to the admin. On `/collaborations`, my outgoing request's UUID appears in a hidden HTML span. A hidden element is still present in the response and can be read by the solver. The identifier should not, by itself, authorize me to accept the request.

The handler for `POST /collab/accept/<request_uuid>` looks up that request and creates the article. The relevant database operations are:

```python
c.execute('SELECT * FROM collab_requests WHERE uuid = ?', (request_uuid,))
request = c.fetchone()

c.execute('''
    INSERT INTO articles (uuid, title, content, author_uuid, collaborator_uuid)
    VALUES (?, ?, ?, ?, ?)
''', (request['article_uuid'], request['title'], request['content'],
      request['from_uuid'], request['to_uuid']))
```

It checks that I am logged in and not an admin. It never checks that my session UUID equals `request['to_uuid']`, the intended recipient. I can therefore accept my own outgoing request even though it was addressed to `admin`. The article is created with me as its author and the admin as its collaborator, without the admin doing anything.

The new article is co-authored with the administrator, and the article template includes both identifiers in hidden spans:

```html
<span class="d-none collaborator-uuid">{{ article.collaborator_uuid }}</span>
```

The solver opens the article through `/home` and reads `collaborator-uuid` from its HTML. This is the admin's user UUID, not the collaboration-request UUID used in the previous step. Supplying it to `/users/<uuid>` returns the admin's plaintext password. The solver logs out of the editor session and logs in normally as `admin`, gaining access to `/data/`.

```mermaid
flowchart LR
    A[POST role=1] --> B[Editor session]
    B --> C[Request a collaboration with admin]
    C --> D[Accept own outgoing request]
    D --> E[Article leaks admin UUID]
    E --> F[Editor API leaks admin password]
    F --> G[Admin-only archive]
```

## The last lock is only a string in a PE file

The administrator-only directory provides `dbconnect.exe` and the encrypted `secrets.zip`. The Windows executable uses the PE (Portable Executable) format, but we do not need to run or disassemble it. Its raw bytes contain a readable configuration with the archive password:

```text
server = '127.0.0.1'
database = 'puzzledb'
username = 'sa'
password = 'PUZZLE+7011_X207+!*'
```

The solver extracts the bytes between the quotes and passes them directly to Python's `zipfile` module. These lines perform the final step after downloading both files:

```python
zip_password = match(rb"password = '([^']+)'", exe, "ZIP password")
with zipfile.ZipFile(io.BytesIO(archive)) as zf:
    flag = zf.read("data.txt", pwd=zip_password).decode().strip()
```

`match` is the solver's helper that returns the first captured regex group. The archive password remains bytes, as `zipfile` expects. Successfully decrypting `data.txt` gives the flag.

The only parsing mistake I made while re-deriving the chain was looking for the JavaScript `acceptCollaboration('...')` call on `/collaborations`. That code is rendered only for *incoming* requests. Mine was outgoing, so its UUID appears in the hidden span directly before the pending badge. Reading the template, rather than guessing at the DOM, made both the parser and the authorization failure obvious.

[`solve.py`](solve.py) follows this path using a fresh random editor account. Registration, the collaboration request, and its acceptance all write to the database through normal application routes; the solver does not edit the database directly or guess the admin UUID.

## Local run

The supplied [`puzzle-official-source.tar.gz`](puzzle-official-source.tar.gz) contains the organizer's [public source](https://github.com/securinets-insat/Securinets-Quals-CTF-2025-Public/tree/main/web/Puzzle), challenge manifest, Windows utility, and encrypted archive. From this directory, extract it and start the Flask image:

```sh
puzzle_dir=$(mktemp -d)
tar -xzf puzzle-official-source.tar.gz -C "$puzzle_dir"
docker build -t puzzle-local "$puzzle_dir/src"
docker run --rm -p 31362:5000 puzzle-local
```

In a second terminal:

```sh
python3 -m pip install requests
python3 solve.py --url http://127.0.0.1:31362
```

The application generates account UUIDs at runtime, so they can differ between fresh instances and registrations. The supplied manifest lists the static challenge flag, and decrypting the included `secrets.zip` with the password above confirms it. The screenshot shows the same value after the full HTTP chain:

![A fresh local run: editor creation through archive extraction.](images/local-solver-run.png)

The ownership check belongs in the acceptance handler: the current user must be the request's recipient. The role-selection bug and password disclosure are separate problems. Fixing acceptance blocks this route to the admin UUID, but editors should still never receive other users' plaintext passwords.
