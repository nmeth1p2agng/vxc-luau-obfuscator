
import { OPCODES } from "./instructions.js";

export class Compiler {
  constructor() {
    this.code = [];
    this.constants = [];
    this.labels = 0;
  }

  emit(op, ...args) {
    this.code.push({
      op,
      args
    });

    return this.code.length - 1;
  }

  label() {
    return `L${this.labels++}`;
  }

  patch(index, target) {
    this.code[index].args[0] = target;
  }

  constant(value) {
    let index = this.constants.indexOf(value);

    if (index === -1) {
      index = this.constants.length;
      this.constants.push(value);
    }

    return index;
  }

  compile(ast) {
    if (ast.type !== "Program") {
      throw new Error("Invalid AST");
    }

    for (const statement of ast.body) {
      this.statement(statement);
    }

    return {
      format: "VXC-IR-1",
      constants: this.constants,
      instructions: this.code
    };
  }

  statement(node) {
    switch (node.type) {
      case "Local":
        node.values.forEach((value, i) => {
          this.expression(value);
          this.emit(
            OPCODES.STORE_VAR,
            node.names[i]
          );
        });
        break;

      case "Assignment":
        if (node.operator !== "=") {
          throw new Error(
            "Compound assignment is not implemented yet"
          );
        }

        node.targets.forEach((target, i) => {
          const value = node.values[i];

          if (!value) return;

          this.expression(value);

          if (target.type === "Identifier") {
            this.emit(
              OPCODES.STORE_VAR,
              target.name
            );
          } else {
            throw new Error(
              "Complex assignment target not supported"
            );
          }
        });
        break;

      case "ExpressionStatement":
        this.expression(node.expression);
        this.emit(OPCODES.POP);
        break;

      case "Return":
        node.values.forEach(value => this.expression(value));
        this.emit(
          OPCODES.RETURN,
          node.values.length
        );
        break;

      case "Do":
        node.body.forEach(statement => this.statement(statement));
        break;

      case "If":
        this.compileIf(node);
        break;

      case "While":
        this.compileWhile(node);
        break;

      default:
        throw new Error(
          `Unsupported statement: ${node.type}`
        );
    }
  }

  compileIf(node) {
    const exits = [];

    for (const branch of node.branches) {
      this.expression(branch.condition);

      const skip = this.emit(
        OPCODES.JUMP_IF_FALSE,
        null
      );

      branch.body.forEach(statement => this.statement(statement));

      exits.push(
        this.emit(OPCODES.JUMP, null)
      );

      this.patch(skip, this.code.length);
    }

    node.alternate.forEach(statement => this.statement(statement));

    for (const exit of exits) {
      this.patch(exit, this.code.length);
    }
  }

  compileWhile(node) {
    const start = this.code.length;

    this.expression(node.condition);

    const exit = this.emit(
      OPCODES.JUMP_IF_FALSE,
      null
    );

    node.body.forEach(statement => this.statement(statement));

    this.emit(OPCODES.JUMP, start);

    this.patch(exit, this.code.length);
  }

  expression(node) {
    switch (node.type) {
      case "Number":
      case "String":
      case "Literal": {
        const index = this.constant(node.value);
        this.emit(OPCODES.LOAD_CONST, index);
        break;
      }

      case "Identifier":
        this.emit(OPCODES.LOAD_VAR, node.name);
        break;

      case "Binary":
        this.expression(node.left);
        this.expression(node.right);
        this.emit(
          OPCODES.BINARY,
          node.operator
        );
        break;

      case "Unary":
        this.expression(node.argument);
        this.emit(
          OPCODES.UNARY,
          node.operator
        );
        break;

      case "Member":
        this.expression(node.object);
        this.emit(
          OPCODES.GET_MEMBER,
          node.property
        );
        break;

      case "Index":
        this.expression(node.object);
        this.expression(node.property);
        this.emit(OPCODES.GET_INDEX);
        break;

      case "Call":
        this.expression(node.callee);

        node.arguments.forEach(arg => {
          this.expression(arg);
        });

        this.emit(
          OPCODES.CALL,
          node.arguments.length
        );
        break;

      default:
        throw new Error(
          `Unsupported expression: ${node.type}`
        );
    }
  }
}

export function compile(ast) {
  return new Compiler().compile(ast);
}
