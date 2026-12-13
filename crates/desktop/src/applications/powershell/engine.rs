use crate::file::{FileSystem, NodeKind};
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

const MAX_SCRIPT: usize = 64 * 1024;
const MAX_RESULTS: usize = 1024;
const COMMANDS: &[&str] = &[
    "Clear-Host",
    "Get-ChildItem",
    "Get-Command",
    "Get-Content",
    "Get-Item",
    "Get-Location",
    "Measure-Object",
    "New-Item",
    "Select-Object",
    "Set-Content",
    "Set-Location",
    "Test-Path",
    "Write-Output",
];

type Result<T> = core::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Text(String),
    Integer(i64),
    Boolean(bool),
    Item {
        name: String,
        path: String,
        directory: bool,
        length: u64,
    },
}

impl Value {
    fn text(&self) -> String {
        match self {
            Self::Text(s) | Self::Item { name: s, .. } => s.clone(),
            Self::Integer(n) => format!("{n}"),
            Self::Boolean(true) => "True".into(),
            Self::Boolean(false) => "False".into(),
        }
    }

    fn property(&self, property: &str) -> Result<Self> {
        match (self, property.to_ascii_lowercase().as_str()) {
            (Self::Item { path, .. }, "fullname") => Ok(Self::Text(path.clone())),
            (Self::Item { length, .. }, "length") => Ok(Self::Integer(*length as i64)),
            (Self::Item { directory, .. }, "psiscontainer") => Ok(Self::Boolean(*directory)),
            (Self::Item { name, .. }, "name") => Ok(Self::Text(name.clone())),
            (Self::Text(value), "length") => Ok(Self::Integer(value.chars().count() as i64)),
            _ => Err(format!(
                "Property '{property}' is unavailable on the input object."
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String, bool),
    End,
    Pipe,
    Assign,
}

fn lex(script: &str) -> Result<Vec<Token>> {
    let mut chars = script.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\n' | ';' => tokens.push(Token::End),
            c if c.is_whitespace() => {}
            '#' => {
                while chars.peek().is_some_and(|c| *c != '\n') {
                    chars.next();
                }
            }
            '|' => tokens.push(Token::Pipe),
            '=' => tokens.push(Token::Assign),
            quote @ ('\'' | '"') => {
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some(c) if c == quote => {
                            if chars.next_if_eq(&quote).is_none() {
                                break;
                            }
                            text.push(quote);
                        }
                        Some('`') if quote == '"' => match chars.next() {
                            Some('n') => text.push('\n'),
                            Some('r') => text.push('\r'),
                            Some('t') => text.push('\t'),
                            Some(c) => text.push(c),
                            None => return Err("Incomplete escape in string.".into()),
                        },
                        Some(c) => text.push(c),
                        None => {
                            return Err("The string is missing its closing quotation mark.".into())
                        }
                    }
                }
                tokens.push(Token::Quoted(text, quote == '"'));
            }
            '(' | ')' | '{' | '}' | '&' | '<' | '>' | '`' => {
                return Err(format!("Unexpected or unsupported character '{c}'."));
            }
            _ => {
                let mut text = String::from(c);
                while let Some(c) = chars.next_if(|c| {
                    !c.is_whitespace()
                        && !matches!(
                            c,
                            ';' | '|'
                                | '='
                                | '\''
                                | '"'
                                | '('
                                | ')'
                                | '{'
                                | '}'
                                | '&'
                                | '<'
                                | '>'
                                | '`'
                        )
                }) {
                    text.push(c);
                }
                tokens.push(Token::Word(text));
            }
        }
    }
    Ok(tokens)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Session {
    pub cwd: String,
    variables: BTreeMap<String, Vec<Value>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event {
    Output(String),
    Error(String),
    Clear,
}

impl Session {
    pub fn new(cwd: String) -> Self {
        Self {
            cwd,
            variables: BTreeMap::new(),
        }
    }

    pub fn run(&mut self, files: &mut FileSystem, script: &str) -> Vec<Event> {
        let tokens = match lex_script(script) {
            Ok(tokens) => tokens,
            Err(error) => return vec![Event::Error(error)],
        };
        let mut events = Vec::new();
        for statement in tokens
            .split(|token| *token == Token::End)
            .filter(|s| !s.is_empty())
        {
            match self.statement(files, statement, &mut events) {
                Ok(values) => {
                    events.extend(values.into_iter().map(|value| Event::Output(value.text())))
                }
                Err(error) => events.push(Event::Error(error)),
            }
            if events.len() > MAX_RESULTS {
                events.truncate(MAX_RESULTS);
                events.push(Event::Error("The output limit was reached.".into()));
                break;
            }
        }
        events
    }

    fn statement(
        &mut self,
        files: &mut FileSystem,
        statement: &[Token],
        events: &mut Vec<Event>,
    ) -> Result<Vec<Value>> {
        let (name, pipeline) = match statement {
            [Token::Word(name), Token::Assign, rest @ ..] if name.starts_with('$') => {
                let name = name[1..].to_ascii_lowercase();
                if name.is_empty()
                    || !name.chars().all(variable_char)
                    || matches!(name.as_str(), "true" | "false" | "null" | "pwd")
                {
                    return Err("Invalid or read-only variable name.".into());
                }
                if !self.variables.contains_key(&name) && self.variables.len() >= 128 {
                    return Err("The variable limit was reached.".into());
                }
                (Some(name), rest)
            }
            _ => (None, statement),
        };
        let mut input = Vec::new();
        for (i, stage) in pipeline.split(|token| *token == Token::Pipe).enumerate() {
            input = self.stage(files, stage, input, i != 0, events)?;
        }
        if let Some(name) = name {
            self.variables.insert(name, input);
            Ok(Vec::new())
        } else {
            Ok(input)
        }
    }

    fn value(&self, token: &Token) -> Result<Vec<Value>> {
        match token {
            Token::Quoted(s, false) => Ok(vec![Value::Text(s.clone())]),
            Token::Quoted(s, true) => {
                let mut out = String::new();
                let mut chars = s.chars().peekable();
                while let Some(c) = chars.next() {
                    if c != '$' || !chars.peek().is_some_and(|c| variable_char(*c)) {
                        out.push(c);
                        continue;
                    }
                    let mut name = String::new();
                    while let Some(c) = chars.next_if(|c| variable_char(*c)) {
                        name.push(c);
                    }
                    for (i, value) in self.variable(&name).iter().enumerate() {
                        if i != 0 {
                            out.push(' ');
                        }
                        out.push_str(&value.text());
                    }
                    if out.len() > MAX_SCRIPT {
                        return Err("The expanded string is too long.".into());
                    }
                }
                Ok(vec![Value::Text(out)])
            }
            Token::Word(s) => Ok(if let Some(variable) = s.strip_prefix('$') {
                if variable.is_empty() || !variable.chars().all(variable_char) {
                    return Err(format!("Unsupported variable expression '{s}'."));
                }
                self.variable(variable)
            } else if let Ok(number) = s.parse::<i64>() {
                vec![Value::Integer(number)]
            } else {
                vec![Value::Text(s.clone())]
            }),
            _ => Err("Expected an argument or expression.".into()),
        }
    }

    fn variable(&self, name: &str) -> Vec<Value> {
        match name.to_ascii_lowercase().as_str() {
            "true" => vec![Value::Boolean(true)],
            "false" => vec![Value::Boolean(false)],
            "pwd" => vec![Value::Text(self.cwd.clone())],
            "null" => Vec::new(),
            name => self.variables.get(name).cloned().unwrap_or_default(),
        }
    }

    fn scalar(&self, token: &Token) -> Result<Value> {
        let mut value = self.value(token)?;
        if value.len() != 1 {
            return Err("Expected a single value.".into());
        }
        Ok(value.remove(0))
    }

    fn expression(&self, tokens: &[Token]) -> Result<Vec<Value>> {
        let (first, rest) = tokens.split_first().ok_or("Expected an expression.")?;
        if rest.is_empty() {
            return self.value(first);
        }
        let mut value = self.scalar(first)?;
        for pair in rest.chunks(2) {
            let [Token::Word(op), operand] = pair else {
                return Err("Expected a binary expression with + or -.".into());
            };
            let rhs = self.scalar(operand)?;
            value = match (op.as_str(), &value, &rhs) {
                ("+", Value::Integer(a), Value::Integer(b)) => {
                    Value::Integer(a.checked_add(*b).ok_or("Integer overflow.")?)
                }
                ("-", Value::Integer(a), Value::Integer(b)) => {
                    Value::Integer(a.checked_sub(*b).ok_or("Integer overflow.")?)
                }
                ("+", Value::Text(a), b) => {
                    let joined = format!("{a}{}", b.text());
                    if joined.len() > MAX_SCRIPT {
                        return Err("The concatenated string is too long.".into());
                    }
                    Value::Text(joined)
                }
                _ => return Err(format!("Unsupported operands for '{op}'.")),
            };
        }
        Ok(vec![value])
    }

    fn stage(
        &mut self,
        files: &mut FileSystem,
        tokens: &[Token],
        input: Vec<Value>,
        piped: bool,
        events: &mut Vec<Event>,
    ) -> Result<Vec<Value>> {
        let (first, rest) = tokens.split_first().ok_or("A pipeline stage is empty.")?;
        let name = match first {
            Token::Word(name) if !name.starts_with('$') && name.parse::<i64>().is_err() => name,
            _ if !piped => return self.expression(tokens),
            _ => return Err("A pipeline stage must start with a command name.".into()),
        };
        let command = match name.to_ascii_lowercase().as_str() {
            "ls" | "dir" | "gci" => "get-childitem".into(),
            "gi" => "get-item".into(),
            "cat" | "type" | "gc" => "get-content".into(),
            "sc" => "set-content".into(),
            "ni" => "new-item".into(),
            "cd" | "sl" => "set-location".into(),
            "pwd" | "gl" => "get-location".into(),
            "echo" | "write" => "write-output".into(),
            "gcm" => "get-command".into(),
            "select" => "select-object".into(),
            "measure" => "measure-object".into(),
            "cls" | "clear" => "clear-host".into(),
            command => String::from(command),
        };
        let accepts_input = matches!(
            command.as_str(),
            "measure-object" | "select-object" | "set-content" | "write-output"
        );
        if piped && !accepts_input {
            return Err(format!(
                "'{name}' does not accept pipeline input in this session."
            ));
        }
        match command.as_str() {
            "write-output" => {
                let mut values = input;
                let arguments = match rest {
                    [Token::Word(option), args @ ..]
                        if option.eq_ignore_ascii_case("-InputObject") =>
                    {
                        if args.is_empty() {
                            return Err("Missing input object.".into());
                        }
                        args
                    }
                    _ => rest,
                };
                for arg in arguments {
                    values.extend(self.value(arg)?);
                    if values.len() > MAX_RESULTS {
                        return Err("The command produced too many objects.".into());
                    }
                }
                Ok(values)
            }
            "get-command" if rest.is_empty() => Ok(COMMANDS
                .iter()
                .map(|name| Value::Text((*name).into()))
                .collect()),
            "clear-host" if rest.is_empty() => {
                events.push(Event::Clear);
                Ok(Vec::new())
            }
            "get-location" if rest.is_empty() => Ok(vec![Value::Text(self.cwd.clone())]),
            "measure-object" if rest.is_empty() => {
                Ok(vec![Value::Text(format!("Count : {}", input.len()))])
            }
            "select-object" => self.select(rest, input),
            "get-childitem" | "get-item" | "get-content" | "set-location" | "test-path"
            | "new-item" | "set-content" => self.file_command(files, &command, rest, input),
            _ if COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(name)) => {
                Err(format!("Unsupported arguments for '{name}'."))
            }
            _ => Err(format!(
                "The term '{name}' is not recognized as a supported command."
            )),
        }
    }

    fn select(&self, rest: &[Token], input: Vec<Value>) -> Result<Vec<Value>> {
        let [Token::Word(option), argument] = rest else {
            return Err("Use Select-Object -First <count> or -ExpandProperty <name>.".into());
        };
        if option.eq_ignore_ascii_case("-First") {
            let Value::Integer(count) = self.scalar(argument)? else {
                return Err("The count must be an integer.".into());
            };
            let count = usize::try_from(count).map_err(|_| "The count must be non-negative.")?;
            return Ok(input.into_iter().take(count).collect());
        }
        if option.eq_ignore_ascii_case("-ExpandProperty") {
            let property = self.scalar(argument)?.text();
            return input
                .iter()
                .map(|value| value.property(&property))
                .collect();
        }
        Err(format!("Unsupported Select-Object parameter '{option}'."))
    }

    fn path(&self, argument: &str) -> Result<String> {
        if argument.is_empty() || argument.contains(['*', '?', '\0']) {
            return Err("Enter a literal path on drive C:.".into());
        }
        let joined = if argument.as_bytes().get(1) == Some(&b':') {
            argument
                .to_ascii_lowercase()
                .starts_with("c:")
                .then(|| argument.replace('/', "\\"))
        } else if argument.starts_with(['\\', '/']) {
            Some(format!("C:{}", argument.replace('/', "\\")))
        } else {
            Some(format!(
                "{}\\{}",
                self.cwd.trim_end_matches('\\'),
                argument.replace('/', "\\")
            ))
        }
        .ok_or("Only drive C: is available in this session.")?;
        if joined.starts_with("C:\\\\") || joined.starts_with("c:\\\\") {
            return Err("Network paths are unavailable in this session.".into());
        }
        let mut parts = Vec::new();
        for part in joined[2..].split('\\') {
            match part {
                "." | "" => {}
                ".." => {
                    parts.pop();
                }
                part => parts.push(part),
            }
        }
        Ok(format!("C:\\{}", parts.join("\\")))
    }

    fn file_command(
        &mut self,
        files: &mut FileSystem,
        command: &str,
        arguments: &[Token],
        mut input: Vec<Value>,
    ) -> Result<Vec<Value>> {
        let mut path = None;
        let mut item_type = None;
        let mut explicit_value = false;
        let mut args = arguments.iter();
        while let Some(arg) = args.next() {
            let option = match arg {
                Token::Word(word) if word.starts_with('-') => word.to_ascii_lowercase(),
                _ => String::new(),
            };
            match option.as_str() {
                "-path" | "-literalpath" if path.is_none() => {
                    path = Some(
                        self.scalar(args.next().ok_or("Missing path argument.")?)?
                            .text(),
                    );
                }
                "-itemtype" if command == "new-item" && item_type.is_none() => {
                    item_type = Some(
                        self.scalar(args.next().ok_or("Missing item type.")?)?
                            .text(),
                    );
                }
                "-value"
                    if matches!(command, "set-content" | "new-item")
                        && !explicit_value
                        && input.is_empty() =>
                {
                    input = self.value(args.next().ok_or("Missing content argument.")?)?;
                    explicit_value = true;
                }
                "" if path.is_none() => path = Some(self.scalar(arg)?.text()),
                "" if command == "set-content" && !explicit_value && input.is_empty() => {
                    input = self.value(arg)?;
                    explicit_value = true;
                }
                _ => return Err("Unexpected file command argument.".into()),
            }
        }
        let argument = path
            .as_deref()
            .or_else(|| (command == "get-childitem").then_some("."))
            .ok_or("A path is required.")?;
        let path = self.path(argument)?;
        let id = files.resolve(&path);
        match command {
            "test-path" => Ok(vec![Value::Boolean(id.is_some())]),
            "set-location" => {
                let id = id
                    .filter(|id| {
                        files
                            .node(*id)
                            .is_some_and(|n| n.kind == NodeKind::Directory)
                    })
                    .ok_or_else(|| format!("Directory '{path}' was not found."))?;
                self.cwd = files.path(id).unwrap_or(path);
                Ok(Vec::new())
            }
            "get-item" => Ok(vec![item(files, id.ok_or_else(|| missing(&path))?)?]),
            "get-childitem" => {
                let id = id.ok_or_else(|| missing(&path))?;
                if files
                    .node(id)
                    .is_some_and(|n| n.kind != NodeKind::Directory)
                {
                    return Ok(vec![item(files, id)?]);
                }
                files.refresh_directory(id).map_err(operation_error)?;
                files
                    .iter_children(id)
                    .take(MAX_RESULTS)
                    .map(|n| item(files, n.id))
                    .collect()
            }
            "get-content" => {
                let node = id
                    .and_then(|id| files.node(id))
                    .ok_or_else(|| missing(&path))?;
                if node.kind != NodeKind::File
                    || node.size.unwrap_or(node.contents.len() as u64) > MAX_SCRIPT as u64
                {
                    return Err("Get-Content requires a text file of at most 64 KiB.".into());
                }
                let bytes = files.read_bytes(&path).map_err(operation_error)?;
                if bytes.len() > MAX_SCRIPT {
                    return Err("The file exceeds the 64 KiB input limit.".into());
                }
                let text = super::super::document::decode_text(&bytes)?;
                Ok(text
                    .lines()
                    .take(MAX_RESULTS)
                    .map(|line| Value::Text(line.into()))
                    .collect())
            }
            "new-item" | "set-content" => {
                let directory = match item_type.as_deref() {
                    Some(kind) if kind.eq_ignore_ascii_case("Directory") && !explicit_value => true,
                    None => false,
                    Some(kind) if kind.eq_ignore_ascii_case("File") => false,
                    _ => return Err("Use -ItemType File or -ItemType Directory.".into()),
                };
                let mut content = String::new();
                for value in input {
                    content.push_str(&value.text());
                    content.push_str("\r\n");
                    if content.len() > MAX_SCRIPT {
                        return Err("The content exceeds the 64 KiB output limit.".into());
                    }
                }
                let id = if let Some(id) = id {
                    if command == "new-item"
                        || files.node(id).is_none_or(|n| n.kind != NodeKind::File)
                    {
                        return Err(format!("An item already exists at '{path}'."));
                    }
                    files
                        .save(id, content.as_bytes())
                        .map_err(operation_error)?;
                    id
                } else {
                    let (parent, name) = path
                        .rsplit_once('\\')
                        .ok_or("A file or directory name is required.")?;
                    let parent = files.resolve(parent).ok_or_else(|| missing(parent))?;
                    let id = if directory {
                        files.mkdir(parent, name)
                    } else {
                        files.touch(parent, name, content.as_bytes())
                    };
                    if id == 0 {
                        return Err(files.last_error.map_or_else(
                            || format!("Could not create '{path}'."),
                            operation_error,
                        ));
                    }
                    id
                };
                if command == "new-item" {
                    Ok(vec![item(files, id)?])
                } else {
                    Ok(Vec::new())
                }
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_and_pipeline_objects_survive_across_commands() {
        let mut files = FileSystem::new();
        let mut session = Session::new("C:\\".into());
        assert_eq!(
            session.run(
                &mut files,
                "$Answer = 39 + 3; Write-Output -inputobject $answer"
            ),
            vec![Event::Output("42".into())]
        );
        assert_eq!(
            session.run(&mut files, "Set-Content -LiteralPath 'note.txt' -Value \"Value: $ANSWER\"; Get-Content note.txt"),
            vec![Event::Output("Value: 42".into())]
        );
        assert_eq!(files.read_bytes(r"C:\note.txt").unwrap(), b"Value: 42\r\n");
        assert_eq!(
            session.run(
                &mut files,
                "Get-ChildItem | Select-Object -ExpandProperty Name"
            ),
            vec![Event::Output("note.txt".into())]
        );
        assert!(
            matches!(&session.run(&mut files, "Get-Content missing.txt")[..], [Event::Error(message)] if message.contains("missing.txt"))
        );
    }
}

fn lex_script(script: &str) -> Result<Vec<Token>> {
    if script.len() > MAX_SCRIPT {
        return Err("The script exceeds the 64 KiB input limit.".into());
    }
    lex(script)
}

fn variable_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn missing(path: &str) -> String {
    format!("Cannot find path '{path}'.")
}

fn operation_error(status: u32) -> String {
    format!("The file operation failed (0x{status:08X}).")
}

fn item(files: &FileSystem, id: u32) -> Result<Value> {
    let node = files.node(id).ok_or("The item no longer exists.")?;
    Ok(Value::Item {
        name: node.name.clone(),
        path: files.path(id).ok_or("The item path is invalid.")?,
        directory: node.kind == NodeKind::Directory,
        length: node.size.unwrap_or(node.contents.len() as u64),
    })
}
