
# SQLAuthTest

Developed during my OSEP studies to assist in exploiting SQL servers in an Active Directory domain.

Still very crude, and might be a little rough around the edges.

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


