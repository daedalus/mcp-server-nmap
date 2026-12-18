"""MCP server for python-nmap network scanning."""

from mcp_server_nmap import mcp


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
