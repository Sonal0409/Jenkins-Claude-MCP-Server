Download claude desktop

https://claude.com/download

Download node js

https://nodejs.org/en/download 

Check the version: go to terminal and execute command: node --version

Open terminal in current folder and execute below command to install and build code

# npm install

Go to Calude desktop --> go to files --> go to settings --> scroll down to Extensions-> Click on manage -> scroll down to Local MCP servers --> Click on Edit config button

you will be taken to the file with name - claude_desktop_config on your machine 
double click and open the file 

Now add this block with required details in the block on "mcpServers": { }

"jenkins-server": {
      "command": "node",
      "args": [
        "C:/Users/sonal/Documents/DevOps/DevOpswithAI/jenkins-mcp-server-new/index.js"
      ],
      "env": {
        "JENKINS_URL": "<your jenkins URL>",
        "JENKINS_USER": "admin",
        "JENKINS_API_TOKEN": "<your jenkins api token>"
      }
    }
Save the file.

after this close the claude desktop ->also stop it form task manager -> wait for few seconds

Now open the claude desktop and go to below path to check if mcp server is added or not 

Go to Calude desktop --> go to files --> go to settings --> scroll down to Extensions-> Click on manage -> scroll down to Local MCP servers --> Check server is added succssfully or not

Now go to the chat options and send prompts to manage Jenkins