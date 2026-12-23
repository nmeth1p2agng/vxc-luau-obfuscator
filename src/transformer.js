export function transform(ast) {
  if (!ast || ast.type !== "Program") {
    throw new Error("Invalid AST");
  }

  return {
    version: "VXC-1",
    instructions: ast.body.map((node, index) => ({
      opcode: `VXC_${node.type.toUpperCase()}`,
      operand: node.value,
      index
    }))
  };
}
