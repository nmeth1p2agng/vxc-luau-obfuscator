
export class Registers {
  constructor() {
    this.values = new Map();
  }

  set(name, value) {
    if (typeof name !== "string") {
      throw new TypeError("Invalid register name");
    }

    this.values.set(name, value);
  }

  get(name) {
    if (!this.values.has(name)) {
      throw new ReferenceError(
        `Undefined variable: ${name}`
      );
    }

    return this.values.get(name);
  }

  has(name) {
    return this.values.has(name);
  }

  clear() {
    this.values.clear();
  }
}
