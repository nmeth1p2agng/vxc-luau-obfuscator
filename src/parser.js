
const PRECEDENCE = {
  or: 1,
  and: 2,
  "<": 3, ">": 3, "<=": 3, ">=": 3,
  "~=": 3, "==": 3,
  "..": 4,
  "+": 5, "-": 5,
  "*": 6, "/": 6, "//": 6, "%": 6,
  "^": 8
};

export class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }

  get current() {
    return this.tokens[this.pos];
  }

  peek(value) {
    return this.current.value === value;
  }

  consume() {
    return this.tokens[this.pos++];
  }

  expect(value) {
    if (!this.peek(value)) {
      throw new SyntaxError(
        `Expected '${value}', got '${this.current.value}'`
      );
    }
    return this.consume();
  }

  identifier() {
    if (this.current.type !== "identifier") {
      throw new SyntaxError(
        `Expected identifier at ${this.current.line}:${this.current.column}`
      );
    }
    return this.consume().value;
  }

  parse() {
    const body = [];

    while (this.current.type !== "eof") {
      if (this.peek(";")) {
        this.consume();
        continue;
      }

      body.push(this.statement());
    }

    return {
      type: "Program",
      body
    };
  }

  block(stops) {
    const body = [];

    while (
      this.current.type !== "eof" &&
      !stops.includes(this.current.value)
    ) {
      if (this.peek(";")) {
        this.consume();
        continue;
      }

      body.push(this.statement());
    }

    return body;
  }

  statement() {
    if (this.peek("local")) {
      this.consume();

      const names = [this.identifier()];

      while (this.peek(",")) {
        this.consume();
        names.push(this.identifier());
      }

      let values = [];

      if (this.peek("=")) {
        this.consume();
        values = this.expressionList();
      }

      return { type: "Local", names, values };
    }

    if (this.peek("return")) {
      this.consume();

      const values =
        ["end", "else", "elseif", "until", "<eof>", ";"]
          .includes(this.current.value)
          ? []
          : this.expressionList();

      return { type: "Return", values };
    }

    if (this.peek("if")) {
      return this.ifStatement();
    }

    if (this.peek("while")) {
      this.consume();
      const condition = this.expression();
      this.expect("do");

      const body = this.block(["end"]);
      this.expect("end");

      return {
        type: "While",
        condition,
        body
      };
    }

    if (this.peek("do")) {
      this.consume();
      const body = this.block(["end"]);
      this.expect("end");

      return { type: "Do", body };
    }

    const first = this.expression();

    if (
      ["=", "+=", "-=", "*=", "/=", "%=", "^="]
        .includes(this.current.value)
    ) {
      const operator = this.consume().value;
      const targets = [first];

      while (this.peek(",")) {
        this.consume();
        targets.push(this.expression());
      }

      const values = this.expressionList();

      return {
        type: "Assignment",
        operator,
        targets,
        values
      };
    }

    if (first.type === "Call") {
      return {
        type: "ExpressionStatement",
        expression: first
      };
    }

    throw new SyntaxError(
      `Invalid statement at ${this.current.line}:${this.current.column}`
    );
  }

  ifStatement() {
    this.expect("if");

    const branches = [];

    let condition = this.expression();
    this.expect("then");

    branches.push({
      condition,
      body: this.block(["elseif", "else", "end"])
    });

    while (this.peek("elseif")) {
      this.consume();

      condition = this.expression();
      this.expect("then");

      branches.push({
        condition,
        body: this.block(["elseif", "else", "end"])
      });
    }

    let alternate = [];

    if (this.peek("else")) {
      this.consume();
      alternate = this.block(["end"]);
    }

    this.expect("end");

    return {
      type: "If",
      branches,
      alternate
    };
  }

  expressionList() {
    const values = [this.expression()];

    while (this.peek(",")) {
      this.consume();
      values.push(this.expression());
    }

    return values;
  }

  expression(min = 0) {
    let left = this.prefix();

    while (true) {
      const op = this.current.value;
      const precedence = PRECEDENCE[op];

      if (precedence === undefined || precedence < min) {
        break;
      }

      this.consume();

      const right = this.expression(
        precedence + (op === "^" || op === ".." ? 0 : 1)
      );

      left = {
        type: "Binary",
        operator: op,
        left,
        right
      };
    }

    return left;
  }

  prefix() {
    const token = this.current;
    let node;

    if (["not", "-", "#"].includes(token.value)) {
      this.consume();

      node = {
        type: "Unary",
        operator: token.value,
        argument: this.expression(7)
      };
    } else if (token.value === "(") {
      this.consume();
      node = this.expression();
      this.expect(")");
    } else if (token.type === "number") {
      this.consume();
      node = { type: "Number", value: token.value };
    } else if (token.type === "string") {
      this.consume();
      node = { type: "String", value: token.value };
    } else if (
      ["true", "false", "nil"].includes(token.value)
    ) {
      this.consume();
      node = { type: "Literal", value: token.value };
    } else if (token.type === "identifier") {
      this.consume();
      node = { type: "Identifier", name: token.value };
    } else {
      throw new SyntaxError(
        `Unexpected expression '${token.value}'`
      );
    }

    return this.postfix(node);
  }

  postfix(node) {
    while (true) {
      if (this.peek(".")) {
        this.consume();

        node = {
          type: "Member",
          object: node,
          property: this.identifier()
        };
      } else if (this.peek("[")) {
        this.consume();

        const property = this.expression();
        this.expect("]");

        node = {
          type: "Index",
          object: node,
          property
        };
      } else if (this.peek("(")) {
        this.consume();

        const args = [];

        if (!this.peek(")")) {
          args.push(...this.expressionList());
        }

        this.expect(")");

        node = {
          type: "Call",
          callee: node,
          arguments: args
        };
      } else {
        break;
      }
    }

    return node;
  }
}

export function parse(tokens) {
  return new Parser(tokens).parse();
}
