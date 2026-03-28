
# SQLAuthTest

Developed during my OSEP studies to assist in exploiting SQL servers in an Active Directory domain.

Still very crude, and might be a little rough around the edges.

## Build

From Linux install mono for dotnet 4.x compatibility from your package repo.

E.g. from debian based distros.

### Install mono binaries
```
sudo apt install mono-complete
```

### Install mono v4.8 reference assemblies (Optional)
Remove `-sdk:4.8` from the build instructions if you are happy to use the default mono reference libraries.
```
# Install .NET 4.8 reference libraries.
wget https://github.com/mono/reference-assemblies/archive/refs/tags/v4.8.zip -O /tmp/v4.8.zip
unzip /tmp/v4.8.zip "reference-assemblies-4.8/v4.8/*" -d /tmp/v4.8
sudo cp -r /tmp/v4.8/reference-assemblies-4.8/v4.8 /usr/lib/mono/
```
### Build SQLExec.dll (optional)
SQLExec is the embedded CLR assembly stored as the const sqlExec starting on line 33. If you wish to alter this then you can embed a new file by replacing the existing hex encoded string. It is used for the `--clr-shell` option which may be useful in the event `xp_cmdshell` is disabled or heavily monitored.
Build the .dll file
```
mcs -platform:x64 -target:library -platform:x64 -r:System.Data.dll -sdk:4.8 SQLExec.cs
```
Embed the .dll file into the source code of SQLAuthTest.exe by generating the lines with

```
python3 embed_file_string.py
```
Then replace the relevant lines in SQLAuthTest.cs

### Build SQLAuthTest.exe
```
mcs -platform:x64 -r:System.Data.dll -r:System.DirectoryServices.dll -sdk:4.8 SQLAuthTest.cs
```

Windows build instructions to come.

## Help 

```
   _____ ____    __    ___         __  __  ______          __
  / ___// __ \  / /   /   | __  __/ /_/ /_/_  __/__  _____/ /_
  \__ \/ / / / / /   / /| |/ / / / __/ __ \/ / / _ \/ ___/ __/
 ___/ / /_/ / / /___/ ___ / /_/ / /_/ / / / / /  __(__  ) /_
/____/\___\_\/_____/_/  |_\__,_/\__/_/ /_/_/  \___/____/\__/


Usage:
	SQLAuthtest.exe --target <target>
Options:
	--target, -t
		(Required) Specify the target, can be domian or single host
	--username, -u
		(Optional) Use for connection with SQL server native authentication.
	--password, -p
		(Optional) Use for connection with SQL server native authentication. If omitted will use stdin.
	--srv-link, -r
		(Optional) Run a shell option on a linked server
	--database, -d
		(Optional) Select a database to connect to, defaults to master.
	--lhost, -l
		(Required for --do-unc) The IP address of responder or ntlmrelayx listener.
	--execute-as, -a
		(Optional) Impersonate another login.
Flags:
	--query-ldap, -q
		(Optional) Specify domain as --target. Does an LDAP lookup for SQL Servers and enumerates for exploits.
	--do-unc, -n
		(Optional) Perform xp_dirtree to coerce authentication.
	--sql-shell, -s
		(Optional) Drop into an SQL like shell, type 'exit' to end. Cannot be used with other options.
	--xp-cmdshell, -x
		(Optional) Drop into a pseudo shell using xp_cmdshell.
	--ole-shell, -o
		(Optional) Drop into a pseudo shell using OLE Automation.
	--clr-shell, -c
		(Optional) Drop into a pseudo shell using embedded .NET stored procedure.
```

## TODO:

- Implement server link crawling.
- Clean up code to use proper technique.
- Open to suggestions.


